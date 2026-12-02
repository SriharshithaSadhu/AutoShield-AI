"""Trusted local artifacts and scoped evidence; never deserialize uploaded models."""

from pathlib import Path
import hashlib, json, os

ROOT = Path(
    os.environ.get("AUTOSHIELD_PROJECT_ROOT", str(Path(__file__).resolve().parents[3]))
).resolve()
CONSTRAINTS = dict(
    min_recall=0.5, max_fpr=0.001, max_model_mib=1.5, max_p95_ms=5, max_memory_mib=512
)


def catalog(root=ROOT):
    manifest = json.loads((root / "models/manifest.json").read_text())
    evidence_path = root / "results/metrics.json"
    evidence = json.loads(evidence_path.read_text())
    observed = {m["name"]: m for m in evidence["methods"]}
    result = []
    for model, spec in manifest["models"].items():
        path = root / "models" / spec["file"]
        cse = spec.get("profile") == "corrected_cse_march1"
        if cse:
            evidence_path = root / "docs/platform/cse_profile_reconstruction.json"
            proof = json.loads(evidence_path.read_text())
            metrics = dict(proof["historical_metrics"])
            metrics["worst_window_fpr"] = metrics["worst_chunk_fpr"]
            scope = "Historical corrected-CSE March 1 evaluation third: 2,191,401 flows, not the entire 6,551,401-row capture. Same-capture development; reconstructed fixed baseline."
            window_label = "Historical completion-ordered chunks (~20,000 flows)"
        else:
            evidence_path = root / "results/metrics.json"
            metrics = dict(observed[spec["method"]])
            metrics["worst_window_fpr"] = metrics["worst_supported_time_window_fpr"]
            scope = "Previously explored NF-ToN-IoT-v3 full chronological development replay; seed42; 9,160,253 rows. Historical measurements, not live metrics."
            window_label = "Worst supported 60-second window"
        reasons = []
        if metrics["recall"] < CONSTRAINTS["min_recall"]:
            reasons.append("Historical recall below 50% floor.")
        if metrics["fpr"] > CONSTRAINTS["max_fpr"]:
            reasons.append("Historical development FPR exceeds 0.1% cap.")
        reasons.append(
            "Independent network validation and live sensor measurements unavailable."
        )
        result.append(
            dict(
                id=model,
                method=spec["method"],
                sha256=spec["sha256"],
                model_bytes=path.stat().st_size,
                threshold=spec["threshold"],
                status="experimental",
                deployment_eligible=False,
                metrics=metrics,
                evidence_scope=scope,
                evidence_file=str(evidence_path.relative_to(root)).replace("\\", "/"),
                telemetry_profile=spec.get("profile", "nf"),
                window_label=window_label,
                evidence_sha256=hashlib.sha256(evidence_path.read_bytes()).hexdigest(),
                rejection_reasons=reasons,
                constraints=CONSTRAINTS,
            )
        )
    return result


def load_runtime(model, root=ROOT):
    import joblib
    from io import BytesIO
    from autoshield.runtime import BehavioralRuntime

    manifest = json.loads((root / "models/manifest.json").read_text())["models"]
    spec = manifest[model]
    path = root / "models" / spec["file"]
    blob = path.read_bytes()
    if hashlib.sha256(blob).hexdigest() != spec["sha256"]:
        raise ValueError("Trusted model hash mismatch")
    if spec.get("profile") == "corrected_cse_march1":
        from .profiles import CseRuntime

        return CseRuntime(joblib.load(BytesIO(blob)), spec["threshold"])
    return BehavioralRuntime(
        joblib.load(BytesIO(blob)), spec["method"], spec["threshold"]
    )
