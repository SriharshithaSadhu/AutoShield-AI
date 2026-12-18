"""Descriptive fit/selection/calibration service evidence; no final evaluation."""

from pathlib import Path
from collections import defaultdict
import json, joblib, numpy as np
from autoshield.platform.native_model import NativeDataset, sha
from autoshield.network.native import contract

ROOT = Path(__file__).resolve().parents[1]


def main():
    ds = NativeDataset(ROOT / "platform_state/native_dataset_v2")
    artifact = ROOT / "models/native/fixed_tree_43.joblib"
    model = joblib.load(artifact)
    report = {
        "model_sha256": sha(artifact),
        "threshold_unchanged": model.threshold,
        "partitions": {},
        "scope": "Publisher label families used for diagnosis only. Existing frozen model, no refit/threshold tuning. Calibration inspected descriptively; not new selection data. Feb26 evaluation and protected UNSW not loaded or scored by this audit.",
    }
    for role in ("fit", "selection", "calibration"):
        x, y, f, rows = ds.load(role)
        score = model.predict_proba(x)[:, 1]
        groups = {}
        for name in sorted(set(f)):
            mask = f == name
            b = mask & (y == 0)
            attack = mask & (y == 1)
            groups[str(name)] = {
                "rows": int(mask.sum()),
                "benign": int(b.sum()),
                "attacks": int(attack.sum()),
                "false_positives": int(((score > model.threshold) & b).sum()),
                "fpr": float((score[b] > model.threshold).mean()) if b.any() else None,
                "score_q05_q50_q95_max": np.quantile(
                    score[mask], [0.05, 0.5, 0.95, 1]
                ).tolist(),
                "feature_q10_q50_q90": np.quantile(
                    x[mask], [0.1, 0.5, 0.9], axis=0
                ).tolist(),
            }
        vectors = defaultdict(set)
        for xi, yi in zip(x, y):
            vectors[tuple(xi)].add(int(yi))
        conflicts = {k for k, v in vectors.items() if len(v) > 1}
        report["partitions"][role] = {
            "rows": len(y),
            "family_groups": groups,
            "exact_vectors_with_both_labels": len(conflicts),
            "rows_on_conflicting_vectors": sum(tuple(v) in conflicts for v in x),
        }
    report["feature_order"] = contract()["feature_ids"]
    (ROOT / "docs/platform/native_service_development_audit_v1.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(
        {
            k: {n: v["rows"] for n, v in d["family_groups"].items()}
            for k, d in report["partitions"].items()
        }
    )


if __name__ == "__main__":
    main()
