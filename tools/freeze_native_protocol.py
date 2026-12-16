"""Freeze the predeclared native experiment before any candidate fitting."""

from pathlib import Path
import json, hashlib, shutil
from autoshield.network.native import contract
from autoshield.platform.native_model import NativeDataset

ROOT = Path(__file__).resolve().parents[1]


def main():
    destination = ROOT / "platform_state/native_dataset_v2"
    destination.mkdir(exist_ok=False)
    policy = json.loads(
        (ROOT / "docs/platform/native_sessions/selection_policy.json").read_text()
    )
    protocol = {
        "id": "native16_ctu_disjoint_days_v1",
        "representation": "autoshield_native16_v1",
        "sessions": policy["sessions"],
        "final_evaluation_independent_network": False,
        "evaluation_history": "Day26 labels/membership audited before protocol; no model scores inspected. Not blind independent network validation.",
        "mapping_contract_sha256": policy["mapping_contract_sha256"],
        "repeats": "Original observations retained; no deduplication or sensitivity policy selected using final scores",
        "target": "Publisher malicious vs benign connection label, whole-connection admitted Native16 segments only",
        "exclusions": "Unknown/background, ambiguous/split/merged/partial/quality-ineligible segments excluded; subset metrics not whole-source attack recall",
        "unique_budget": 8,
        "seeds": [43, 44],
        "models": [
            "standardized_logistic_baseline",
            "fixed_extra_trees",
            "matched_random",
            "existing_mopso",
        ],
        "fit_policy": "First chronological 80% of fitting day trains estimator and MI ranking; last20% only benign scores set internal selection operating threshold",
        "selection_policy": "Feasibility at train-tail-calibrated threshold, then normalized violation sum, partial AUC, model size, ordinal",
        "final_calibration": "Locked models only, maximum benign score of separate Feb22 session, strict >",
        "final_evaluation": "Once all choices locked, score Feb26 labeled admitted subset; no threshold tuning",
        "search_space": {
            "trees": [16, 64],
            "depth": [3, 8],
            "features": [8, 16],
            "balanced": [0, 1],
        },
        "constraints": {
            "min_recall": 0.5,
            "max_fpr": 0.001,
            "max_model_mib": 1.5,
            "max_batch_p95_ms_per_row": 5,
        },
        "runtime_limit_s": 300,
        "statistical_reporting": "Confusion counts, family and ten supported chronological blocks; IID illustrations conditional only, no population assurance",
        "promotion": "Never automatically qualify/promote; independent network/live arrival/resource qualification unavailable",
        "row_identity": "SHA256(source PCAP SHA256 + local segment ID); original local segment ID retained separately. Resolves cross-capture audit namespace collisions without changing labels/features.",
    }
    raw = json.dumps(protocol, sort_keys=True, indent=2).encode()
    (destination / "protocol.json").write_bytes(raw)
    manifest = {
        "profile": protocol["representation"],
        "schema_sha256": contract()["schema_sha256"],
        "protocol_sha256": hashlib.sha256(raw).hexdigest(),
        "admitted_for_experimental_training": True,
        "partitions": {},
    }
    for role, day in policy["sessions"].items():
        source = (
            ROOT / "platform_state/native_sessions_v1" / day / "native16_labeled.jsonl"
        )
        target = destination / (role + ".jsonl")
        audit = ROOT / "docs/platform/native_sessions" / (day + ".json")
        d = json.loads(audit.read_text())
        with target.open("w", encoding="utf-8") as out:
            for line in source.read_text(encoding="utf-8").splitlines():
                row = json.loads(line)
                row["local_segment_id"] = row["id"]
                row["id"] = hashlib.sha256(
                    (d["files"]["pcap"]["sha256"] + ":" + row["id"]).encode()
                ).hexdigest()
                out.write(json.dumps(row) + "\n")
        manifest["partitions"][role] = {
            "file": target.name,
            "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
            "source_sha256": d["files"]["pcap"]["sha256"],
            "mapping_audit_sha256": hashlib.sha256(audit.read_bytes()).hexdigest(),
            "day": day,
        }
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2))
    NativeDataset(destination)
    (ROOT / "docs/platform/native_protocol_v1.json").write_bytes(raw)
    (ROOT / "docs/platform/native_dataset_manifest_v1.json").write_text(
        json.dumps(manifest, indent=2)
    )
    print("Frozen and validated protocol", manifest["protocol_sha256"])


if __name__ == "__main__":
    main()
