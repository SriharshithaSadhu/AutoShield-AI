"""Plot saved engineering measurements; no traffic, labels or model inference."""

import json
from pathlib import Path
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "docs/platform"
OUT = DATA / "images"


def main():
    OUT.mkdir(exist_ok=True)
    runs = json.loads((DATA / "flow_pressure_comparison.json").read_text())["runs"]
    fig, axes = plt.subplots(1, 2, figsize=(11, 4), layout="constrained")
    labels = [str(r["cap"]) for r in runs]
    axes[0].bar(
        labels, [r["sampled_peak_rss_bytes"] / 2**20 for r in runs], color="#276b8c"
    )
    axes[0].set(
        xlabel="Maximum active flow states",
        ylabel="Sampled worker RSS (MiB)",
        title="Larger flow capacity costs memory",
    )
    axes[1].bar(
        labels,
        [r["reasons"].get("capacity_eviction", 0) for r in runs],
        color="#af653c",
    )
    axes[1].set(
        xlabel="Maximum active flow states",
        ylabel="Evicted segments",
        title="Evictions decrease; Native16 eligibility stays zero",
    )
    fig.suptitle("Same 40,788-packet source; one measurement per configuration")
    fig.savefig(OUT / "multiresolution-flow-pressure.png", dpi=160)
    plt.close(fig)
    names = ["fifo_v3", "fifo_v3_repeat", "priority_v3", "priority_v3_repeat"]
    trials = [
        json.loads((DATA / f"multiresolution_{n}.json").read_text()) for n in names
    ]
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5), layout="constrained")
    labels = ["FIFO 1", "FIFO 2", "Priority 1", "Priority 2"]
    axes[0].bar(
        labels,
        [
            d["window_delivery"]["complete_window_end_to_receipt_p95_ms"] / 1000
            for d in trials
        ],
        color=["#777777"] * 2 + ["#276b8c"] * 2,
    )
    axes[0].axhline(
        2, color="#af653c", linestyle="--", label="Configured 2s event-time lateness"
    )
    axes[0].set(
        ylabel="Window end to server receipt p95 (s)",
        title="Window receipt is not an alert deadline",
    )
    axes[0].legend(fontsize=8)
    bottom = [0] * 4
    for key, label, color in [
        ("packet_queue_dropped", "Raw detail delivery loss", "#276b8c"),
        ("summary_queue_dropped", "Flow/window summary delivery loss", "#af653c"),
    ]:
        vals = [d["agent"][key] for d in trials]
        axes[1].bar(labels, vals, bottom=bottom, label=label, color=color)
        bottom = [a + b for a, b in zip(bottom, vals)]
    axes[1].set(
        ylabel="Dropped outbound records",
        title="All trials also need explicit loss accounting",
    )
    axes[1].legend(fontsize=8)
    fig.suptitle(
        "Controlled benign loopback; 320 queue slots each; descriptive trials only\nPriority 2 also lost 10 packets in the collector before aggregation"
    )
    fig.savefig(OUT / "multiresolution-delivery-tradeoffs.png", dpi=160)
    plt.close(fig)


if __name__ == "__main__":
    main()
