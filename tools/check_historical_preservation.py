"""Hash historical ledgers without loading observations or scoring protected data."""

from pathlib import Path
import argparse, datetime, hashlib, json


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--research-root", type=Path, required=True)
    a = parser.parse_args()
    root = a.research_root.resolve()
    rows = []
    for name in [
        "network_context_2026-11-21/milestone_sha256.json",
        "network_context_2026-11-21/input_sha256.json",
        "multienvironment_2026-11-21/milestone_sha256.json",
        "behavioral_observation_2026-11-22/milestone_sha256.json",
    ]:
        path = root / "results" / name
        ledger = json.loads(path.read_text())
        checked = 0
        for relative, expected in ledger.items():
            target = (root / relative).resolve()
            if not target.is_relative_to(root):
                raise ValueError("Ledger target leaves research root")
            if sha(target) != expected:
                raise ValueError("Historical identity changed: " + relative)
            checked += 1
        rows.append({"ledger": str(path.relative_to(root)), "unchanged_files": checked})
    result = {
        "checked_at": datetime.datetime.now().astimezone().isoformat(),
        "ledgers": rows,
        "scope": "Historical artifact identity checks only; entries can overlap. No observations loaded or scored.",
    }
    (
        Path(__file__).resolve().parents[1]
        / "docs/platform/historical_preservation.json"
    ).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
