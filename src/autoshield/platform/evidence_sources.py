"""Build evidence only from trusted artifacts and server-owned research records."""

from pathlib import Path
import hashlib, json
from sqlalchemy import select
from autoshield.runtime import RAW_FIELDS
from .catalog import ROOT
from .profiles import CSE_FIELDS
from .evidence import CandidateEvidence, Schema, Evaluation, Resource, environment_id
from .store import SearchCandidate, SearchJob


def schema_for(method):
    if method == "autoshield_native16_v1":
        from autoshield.network.native import contract

        spec = contract()
        return Schema(
            name=spec["profile"],
            fields=list(spec["feature_ids"]),
            units={"contract_sha256": spec["schema_sha256"]},
            representation=method,
            dimension=16,
            availability="completed_unflagged_native_flow",
        )
    if method == "cse_core6":
        return Schema(
            name="corrected_cse_core6_v1",
            fields=list(CSE_FIELDS),
            units={
                "Flow Duration": "microseconds",
                "packet_fields": "counts",
                "length_fields": "bytes",
            },
            representation=method,
            dimension=6,
        )
    if method not in ["flow14", "hybrid38"]:
        raise ValueError("Unsupported trusted model representation")
    return Schema(
        name="nf_completed_flow_v1",
        fields=list(RAW_FIELDS),
        units={
            "FLOW_DURATION_MILLISECONDS": "milliseconds",
            "packet_fields": "counts",
            "length_fields": "bytes",
        },
        representation=method,
        dimension=14 if method == "flow14" else 38,
    )


def report(path):
    return json.loads(path.read_text()) if path.is_file() else None


def bundled(root=ROOT):
    manifest = report(root / "models/manifest.json")
    nf = report(root / "results/metrics.json")
    env = environment_id()
    result = []
    for model_id, spec in manifest["models"].items():
        if Path(spec["file"]).name != spec["file"]:
            raise ValueError("Unsafe trusted artifact filename")
        blob = (root / "models" / spec["file"]).read_bytes()
        actual = hashlib.sha256(blob).hexdigest()
        schema = schema_for(spec["method"])
        version = model_id + "@" + spec["sha256"][:16]
        resources = [
            Resource(
                metric="model_bytes",
                value=len(blob),
                environment=env,
                definition="Checksum-addressed serialized artifact bytes.",
                source="models/" + spec["file"],
            )
        ]
        app = {}
        per_family = {}
        deployment_env = None
        uncertainty = {
            "status": "not_established",
            "reason": "Temporal dependence and repeated observations do not establish iid calibration/deployment.",
        }
        if spec["method"] == "cse_core6":
            proof = report(root / "docs/platform/cse_profile_reconstruction.json")
            metrics = proof["historical_metrics"]
            data_sha = proof["source_sha256"]
            if proof["model_sha256"] != spec["sha256"]:
                raise ValueError(
                    "CSE historical evidence does not match model identity"
                )
            training = {
                "dataset": "Corrected CSE-CIC-IDS2018 March 1",
                "source_sha256": data_sha,
                "rows": proof["training_rows"],
                "chronological_fit_end": proof["train_end"],
                "scope": proof["reconstruction"],
                "protocol_source_hashes": proof["source_code_sha256"],
            }
            selection = {
                "method": "Fixed historical 60-tree/15-leaf LightGBM configuration, seed42; no new search."
            }
            calibration = {
                "dataset": "same corrected capture",
                "rows": proof["calibration_benign"],
                "threshold": proof["threshold"],
                "method": "Known order-statistic tolerance threshold; strict score > threshold",
                "partition_start": proof["train_end"],
                "partition_end": proof["evaluation_start"],
                "iid_established": False,
            }
            v = Evaluation(
                dataset="Corrected CSE March 1",
                partition="historical final third; same-capture development",
                source_sha256=data_sha,
                benign=metrics["benign"],
                attacks=metrics["attacks"],
                fp=metrics["fp"],
                tp=metrics["tp"],
            )
            worst = {
                "definition": "Historical completion-ordered ~20000-flow chunks",
                "fpr": metrics["worst_chunk_fpr"],
                "chunks_over_pooled_cap": metrics["chunks_over_cap"],
            }
            validation = report(root / "docs/platform/cse_application_validation.json")
            if validation and validation["model_sha256"] == spec["sha256"]:
                app = {
                    **validation["prediction_equivalence"],
                    "model_sha256": spec["sha256"],
                }
                per_family = validation["metrics"]["family"]
                timing = validation["application_run"]["timings"]
                if "environment_id" in timing and "os_process_peak_rss_bytes" in timing:
                    deployment_env = timing["environment_id"]
                    resources.append(
                        Resource(
                            metric="process_peak_rss_bytes",
                            value=timing["os_process_peak_rss_bytes"],
                            environment=deployment_env,
                            definition="OS-reported process-lifetime peak through complete historical application replay; includes startup; excludes later verification.",
                            source="docs/platform/cse_application_validation.json",
                        )
                    )
            bench = report(root / "docs/platform/cse_service_benchmark.json")
            if bench and bench["model_sha256"] == spec["sha256"]:
                resources.append(
                    Resource(
                        metric="single_flow_service_p95_ms",
                        value=bench["service_ms"]["p95"],
                        environment=bench["environment_id"],
                        definition="Single completed-flow record construction, validation, native inference and threshold; no collector/network/SQL/browser IO.",
                        source="docs/platform/cse_service_benchmark.json",
                    )
                )
            sources = [
                "docs/platform/cse_profile_reconstruction.json",
                "docs/platform/cse_application_validation.json",
                "docs/platform/cse_service_benchmark.json",
            ]
        else:
            metrics = next(m for m in nf["methods"] if m["name"] == spec["method"])
            data_sha = None
            training = {
                "scope": "Existing mixed-environment development training; see conducted_experiments/08_behavioral_detection.md. No claim of independent target-network training."
            }
            selection = {
                "method": "Original frozen seed42 shared-pool selection; unchanged historical artifact."
            }
            calibration = {
                "threshold": spec["threshold"],
                "method": "Original shared benign calibration threshold; iid/stationarity not established.",
            }
            v = Evaluation(
                dataset=nf["dataset"],
                partition="previously explored chronological development tail",
                benign=metrics["benign"],
                attacks=metrics["attacks"],
                fp=metrics["fp"],
                tp=metrics["tp"],
            )
            per_family = {
                name: {**values, "attacks": values["n"]}
                for name, values in metrics["family"].items()
            }
            worst = {
                "definition": "Supported 60-second windows in historical full replay",
                "fpr": metrics["worst_supported_time_window_fpr"],
            }
            sources = ["results/metrics.json", "results/resource_benchmark.json"]
        e = CandidateEvidence(
            version_id=version,
            model_id=model_id,
            artifact_sha256=spec["sha256"],
            artifact_integrity="verified" if actual == spec["sha256"] else "invalid",
            feature_schema=schema,
            schema_verified=True,
            training=training,
            selection=selection,
            calibration=calibration,
            evaluation=v,
            per_family=per_family,
            worst_window=worst,
            uncertainty=uncertainty,
            resources=resources,
            application_validation=app,
            deployment_environment=deployment_env,
            source_reports=sources,
        )
        result.append((e, blob))
    return result


def search_candidates(sessions, directory):
    result = []
    env = environment_id()
    with sessions() as s:
        rows = s.execute(
            select(SearchCandidate, SearchJob)
            .join(SearchJob, SearchJob.id == SearchCandidate.job_id)
            .order_by(SearchCandidate.id.desc())
            .limit(100)
        )
        for c, j in rows:
            if j.request.get("telemetry_profile") == "autoshield_native16_v1":
                continue
            ev = c.evidence
            name = ev.get("artifact_filename")
            sha = ev.get("artifact_sha256")
            if not name or Path(name).name != name or not sha:
                continue
            path = directory / name
            if not path.is_file():
                continue
            diag = (
                j.result.get("diagnostic")
                if j.result.get("selected_ordinal") == c.ordinal
                else None
            )
            evaluation = (
                Evaluation(
                    dataset="NF-ToN-IoT-v3",
                    partition="previously explored development diagnostic",
                    benign=diag["benign"],
                    attacks=diag["attacks"],
                    fp=diag["fp"],
                    tp=diag["tp"],
                )
                if diag
                else None
            )
            model_id = "search_" + j.id + "_" + str(c.ordinal)
            e = CandidateEvidence(
                version_id=model_id + "@" + sha[:16],
                model_id=model_id,
                artifact_sha256=sha,
                feature_schema=schema_for("flow14"),
                schema_verified=True,
                training={
                    "dataset": "NF-ToN-IoT-v3",
                    "rows": j.result.get("train_rows"),
                    "requested_rows": j.request.get("fit_rows"),
                    "cache_hashes": j.result.get("source_cache_sha256", {}),
                    "partition_ranges": j.result.get("partition_row_ranges", {}),
                },
                selection=ev,
                calibration={
                    "threshold": (
                        j.result.get("calibration_threshold") if diag else None
                    ),
                    "method": j.result.get("calibration_method") if diag else None,
                    "status": "winner only" if diag else "pending",
                },
                evaluation=evaluation,
                per_family=diag.get("family_recall", {}) if diag else {},
                worst_window=(
                    {
                        "fpr": diag.get("worst_supported_10block_fpr"),
                        "definition": "Ten chronological sample blocks, >=20 benign each.",
                    }
                    if diag
                    else {}
                ),
                resources=[
                    Resource(
                        metric="model_bytes",
                        value=path.stat().st_size,
                        environment=env,
                        definition="Serialized candidate bytes",
                        source="server-owned search artifact",
                    )
                ],
                source_reports=["database:search_job:" + j.id],
                status_note="Experimental reference candidate. No independent qualification or automatic deployment.",
            )
            result.append((e, path.read_bytes()))
    return result
