"""Figures from measured native/ingestion artifacts; no model selection."""

from pathlib import Path
import json
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

DATA = Path(__file__).resolve().parents[1] / "docs/platform"


def main():
    results = json.loads((DATA / "native_first_experiment.json").read_text())["results"]
    names = [r["name"] for r in results]
    y = list(range(len(names)))
    fig, ax = plt.subplots(1, 2, figsize=(11, 5), layout="constrained")
    ax[0].barh(y, [100 * r["evaluation"]["recall"] for r in results], color="#276b8c")
    ax[0].axvline(50, ls="--", color="#af653c")
    ax[0].set(
        xlim=(0, 100),
        xlabel="Recall (%) on eligible labeled subset",
        yticks=y,
        yticklabels=names,
    )
    ax[1].barh(y, [100 * r["evaluation"]["fpr"] for r in results], color="#af653c")
    ax[1].axvline(0.1, ls="--", color="black", label="Original 0.1% FPR cap")
    ax[1].set(xlabel="False-positive rate (%)", yticks=y, yticklabels=names)
    ax[1].legend()
    fig.suptitle(
        "First Native16 models: high subset recall, all fail the FPR constraint\nSame-device disjoint-session evaluation; no live qualification"
    )
    fig.savefig(DATA / "images/first-native-operating-point.png", dpi=160)
    plt.close(fig)
    days = ["2023-02-20", "2023-02-21", "2023-02-22", "2023-02-26"]
    audits = [
        json.loads((DATA / "native_sessions" / (d + ".json")).read_text()) for d in days
    ]
    b = [r["native16"]["whole_connection_Benign"] for r in audits]
    m = [r["native16"]["whole_connection_Malicious"] for r in audits]
    other = [r["native_exported_segments"] - x - z for r, x, z in zip(audits, b, m)]
    fig, ax = plt.subplots(figsize=(10, 4), layout="constrained")
    ax.bar(days, b, label="Mapped benign", color="#276b8c")
    ax.bar(days, m, bottom=b, label="Mapped malicious", color="#af653c")
    ax.bar(
        days,
        other,
        bottom=[x + z for x, z in zip(b, m)],
        label="No admitted binary label/features",
        color="#aaaaaa",
    )
    ax.set(
        ylabel="Exported native segments",
        title="Observation coverage is separate from subset model performance",
    )
    ax.legend()
    fig.savefig(DATA / "images/first-native-coverage.png", dpi=160)
    plt.close(fig)
    before = json.loads((DATA / "ingestion_profile_before.json").read_text())
    after = json.loads((DATA / "ingestion_profile_after.json").read_text())
    fig, ax = plt.subplots(1, 2, figsize=(10, 4), layout="constrained")
    ax[0].bar(
        ["Before", "Cache"],
        [before["sql_statements"]["SELECT"], after["sql_statements"]["SELECT"]],
        color=["#888888", "#276b8c"],
    )
    ax[0].set(ylabel="Executed SELECT statements")
    ax[1].bar(
        ["Before", "Cache"],
        [sum(r["server_ms"] for r in d["requests"]) / 1000 for d in (before, after)],
        color=["#888888", "#276b8c"],
    )
    ax[1].set(ylabel="Summed server processing seconds")
    fig.suptitle(
        "Identical saved 1,987-packet trace, real authenticated ASGI/SQL\nSingle replay pair; not live transport or statistical superiority"
    )
    fig.savefig(DATA / "images/ingestion-sql-profile.png", dpi=160)
    plt.close(fig)


if __name__ == "__main__":
    main()
