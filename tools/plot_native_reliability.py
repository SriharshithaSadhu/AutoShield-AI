"""Scientific plots from saved mapping/soak artifacts, no fitting or scoring."""

from pathlib import Path
import json
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

DATA = Path(__file__).resolve().parents[1] / "docs/platform"


def main():
    m = json.loads((DATA / "ctu_session_mapping.json").read_text(encoding="utf-8"))
    fig, axes = plt.subplots(1, 3, figsize=(12, 4.6), layout="constrained")
    entries = [
        (
            "Source frames",
            [
                m["verified_membership"].get(k, 0)
                for k in ("verified_benign", "verified_malicious", "unknown")
            ],
            ["Benign\nmembership", "Malicious\nmembership", "Unknown"],
        ),
        (
            "Native segments",
            [
                m["native16"].get("whole_connection_Benign", 0),
                m["native16"].get("whole_connection_Malicious", 0),
                m["native_exported_segments"]
                - m["native16"].get("whole_connection_Benign", 0)
                - m["native16"].get("whole_connection_Malicious", 0),
            ],
            [
                "Benign whole\nconnection",
                "Malicious whole\nconnection",
                "No admitted\nlabel",
            ],
        ),
        (
            "IP windows",
            [
                m["window12"].get(k, 0)
                for k in (
                    "verified_benign_activity",
                    "verified_malicious_activity",
                    "mixed",
                    "unknown",
                )
            ],
            ["Benign", "Malicious", "Mixed", "Unknown"],
        ),
    ]
    for ax, (title, vals, labels) in zip(axes, entries):
        ax.bar(
            range(len(vals)),
            vals,
            color=["#276b8c", "#af653c", "#888888", "#aaaaaa"][: len(vals)],
        )
        ax.set_xticks(range(len(vals)), labels, fontsize=8)
        ax.set_title(title)
        ax.set_ylabel("Count within this observation unit")
        for i, v in enumerate(vals):
            ax.text(i, v, str(v), ha="center", va="bottom", fontsize=8)
        ax.margins(y=0.16)
    fig.suptitle(
        "One CTU-SME-11 session: conservative source-label membership\nSeparate denominators; no model evaluation or native dataset admission"
    )
    fig.savefig(DATA / "images/native-label-membership.png", dpi=160)
    plt.close(fig)
    source = DATA / "operational_soak_retry_600s.json"
    if not source.exists():
        return
    d = json.loads(source.read_text(encoding="utf-8"))
    samples = d["samples"]
    fig, axes = plt.subplots(2, 1, figsize=(10, 6), layout="constrained", sharex=True)
    t = [r["elapsed_s"] for r in samples]
    axes[0].plot(
        t, [r["process_rss_bytes"] / 2**20 for r in samples], label="Agent/workload RSS"
    )
    # The saved first retry sampled the Windows API launcher, not its worker.
    # Exclude that series rather than presenting it as API memory.
    axes[0].set(ylabel="Sampled RSS (MiB)")
    axes[0].legend()
    for k, label in [
        ("packet_queue_dropped", "Raw-detail outbound drops"),
        ("summary_queue_dropped", "Summary outbound drops"),
    ]:
        axes[1].plot(t, [r["health"].get(k, 0) for r in samples], label=label)
    axes[1].set(
        xlabel="Elapsed workload seconds", ylabel="Cumulative reported dropped records"
    )
    axes[1].legend()
    for ax in axes:
        ax.axvspan(
            d["duration_target_s"] * 0.4,
            d["duration_target_s"] * 0.4 + 10,
            color="#af653c",
            alpha=0.15,
        )
    fig.suptitle(
        "Authorized benign loopback soak; shaded interval = injected delivery outage\nNot attack accuracy, physical memory isolation or Raspberry Pi evidence"
    )
    fig.savefig(DATA / "images/native-reliability-soak.png", dpi=160)
    plt.close(fig)


if __name__ == "__main__":
    main()
