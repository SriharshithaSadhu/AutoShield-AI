"""Trusted local native artifacts: experimental registry evidence, never uploads."""

from pathlib import Path
import os, json, hashlib
from .evidence import CandidateEvidence, Evaluation, Resource, environment_id
from .evidence_sources import schema_for


def native_candidates(directory=None):
    configured = str(directory) if directory is not None else os.getenv("AUTOSHIELD_NATIVE_EXPERIMENT")
    if not configured:
        bundled = Path(__file__).resolve().parents[3] / "models/native"
        if not (bundled / "results.json").exists():
            return []
        configured = str(bundled)
    root = Path(configured).resolve()
    report = json.loads((root / "results.json").read_text())
    output = []
    for r in report["results"]:
        if Path(r["artifact"]).name != r["artifact"]:
            raise ValueError("Unsafe native artifact name")
        blob = (root / r["artifact"]).read_bytes()
        if hashlib.sha256(blob).hexdigest() != r["artifact_sha256"]:
            raise ValueError("Native artifact checksum failed")
        m = r["evaluation"]
        schema = schema_for("autoshield_native16_v1")
        evidence = CandidateEvidence(
            version_id="native_" + r["name"] + "@" + r["artifact_sha256"][:16],
            model_id="native_" + r["name"],
            artifact_sha256=r["artifact_sha256"],
            feature_schema=schema,
            schema_verified=True,
            training={
                "dataset": "CTU-SME-11 Echo fit day2023-02-20",
                "manifest_sha256": report["dataset_manifest_sha256"],
                "protocol_sha256": report["protocol_sha256"],
                "preprocessing": "Frozen Native16, train-only MI subset and estimator preprocessing",
            },
            selection={
                "lock_sha256": report["selection_lock_sha256"],
                "day": "2023-02-21",
            },
            calibration={
                "day": "2023-02-22",
                "threshold": r["threshold"],
                "method": "Separate benign maximum, strict >",
            },
            evaluation=Evaluation(
                dataset="CTU-SME-11 Echo",
                partition="2023-02-26 labeled eligible subset",
                benign=m["benign"],
                attacks=m["attacks"],
                fp=m["fp"],
                tp=m["tp"],
                independent=False,
            ),
            per_family=m["family_recall"] or {},
            worst_window={"fpr": m["worst_supported_10block_fpr"]},
            resources=[
                Resource(
                    metric="model_bytes",
                    value=len(blob),
                    environment=environment_id(),
                    definition="Actual compressed native artifact bytes",
                    source="native experiment",
                )
            ],
            application_validation={
                "reload_scores_identical": r["reload_scores_identical"],
                "rows": m["rows"],
                "model_sha256": r["artifact_sha256"],
            },
            uncertainty={
                "status": "assumptions_unverified",
                "note": "Same device/source sessions; partial observability and repeated frames",
            },
            collector_arrival_verified=False,
            status_note="Actual native model, experimental offline only; no automatic promotion or live accuracy claim",
        )
        output.append((evidence, blob))
    return output


def compliant_native_candidate():
    """Locked observed-compliance evidence; never grants live qualification."""
    root = Path(__file__).resolve().parents[3]
    directory = root / "models/native_compliant_v4"
    r = json.loads((directory / "evidence.json").read_text(encoding="utf-8"))
    if Path(r["artifact"]).name != r["artifact"]:
        raise ValueError("Unsafe locked native filename")
    blob = (directory / r["artifact"]).read_bytes()
    if hashlib.sha256(blob).hexdigest() != r["artifact_sha256"]:
        raise ValueError("Locked compliant native checksum mismatch")
    manifest = json.loads((root / "docs/platform/native_low_fpr_manifest_v4.json").read_text(encoding="utf-8"))
    lock = root / "docs/platform/native_low_fpr_calibration_lock_v4.json"
    m = r["heldout"]
    evidence = CandidateEvidence(
        version_id="native_compliant_v4@" + r["artifact_sha256"][:16],
        model_id="native_compliant_v4", artifact_sha256=r["artifact_sha256"],
        feature_schema=schema_for("autoshield_native16_v1"), schema_verified=True,
        training={"dataset":"CTU-SME-11 Echo Feb20–22", "manifest":manifest,
                  "preprocessing":"Native16 v1; train-only MI subset; ExtraTrees"},
        selection={"protocol":"native_low_fpr_v4", "seed":r["seed"], "config":r["config"]},
        calibration={"threshold":r["threshold"], "day":"2023-02-24", "method":"Separate benign maximum; strict >", "lock_sha256":hashlib.sha256(lock.read_bytes()).hexdigest()},
        evaluation=Evaluation(dataset="CTU-SME-11 Echo",partition="Feb25 admitted chronological held-out",benign=m["tn"]+m["fp"],attacks=m["tp"]+m["fn"],fp=m["fp"],tp=m["tp"],independent=False),
        per_family=m["per_family"], worst_window={"fpr":m["worst_supported_block_fpr"]},
        resources=[Resource(metric="model_bytes",value=len(blob),environment=environment_id(),definition="Locked compressed artifact bytes",source="v4 held-out experiment")],
        application_validation={"qualification_levels":{"A":True,"B":True,"C":False,"D":False},"per_service":m["per_service"],"batch32_p95_ms_per_row":r["batch32_p95_ms_per_row"]},
        uncertainty={"status":"not_established","note":"Dependent same-device observations; selected among seven comparisons; fresh confirmation required"},
        collector_arrival_verified=False,source_reports=["docs/platform/native_low_fpr_heldout_v4.json"],
        status_note="B: held-out observed compliant; C/D false. Experimental only; no automatic promotion.")
    return [(evidence,blob)]
