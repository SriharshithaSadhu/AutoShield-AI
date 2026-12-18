"""Server-approved native development jobs, isolated by the existing supervisor."""

import os, json, time, uuid
from pathlib import Path
from sqlalchemy import select
from .native_model import NativeDataset, experiment, sha
from .store import SearchJob, SearchCandidate, Audit
from .search import checkpoint, Cancelled

APPROVED_MANIFEST = "c62bc443645a2445b9093837ce258923824d2fe293d8987e0d8d3354e4d7ce54"


def approved_dataset():
    configured = os.getenv("AUTOSHIELD_NATIVE_DATA")
    if not configured:
        raise ValueError("No operator-approved native directory configured")
    directory = Path(configured).resolve()
    if sha(directory / "manifest.json") != APPROVED_MANIFEST:
        raise ValueError("Native manifest is not in the server allowlist")
    NativeDataset(directory)
    return directory


def run_native_search(jid, S, directory, artifacts):
    uuid.UUID(jid)
    directory = approved_dataset()
    with S.begin() as s:
        j = s.get(SearchJob, jid)
        if j.state != "queued":
            return
        request = j.request
        if request["native_dataset_id"] != APPROVED_MANIFEST:
            raise ValueError("Native manifest identity mismatch")
        j.state = "running"
        s.add(
            Audit(
                kind="native_search_started",
                detail={
                    "job_id": jid,
                    "manifest": APPROVED_MANIFEST,
                    "evaluation_scope": "previously scored development, never independent validation",
                },
            )
        )
    started = time.perf_counter()

    def check():
        checkpoint(S, jid)
        if time.perf_counter() - started > request["runtime_budget_s"]:
            raise TimeoutError("Native job runtime budget")

    def candidate(algorithm, seed, record):
        # Retain completed fit evidence even if cancellation arrived during it.
        with S.begin() as s:
            j = s.get(SearchJob, jid)
            ordinal = j.completed_candidates
            evidence = dict(
                record,
                selection_standardized_partial_auc=record.get("partial_auc"),
                model_bytes=record.get("metrics", {}).get("serialized_size_mb", 0)
                * 2**20,
                stage="selection",
                deployment_eligible=False,
                representation="autoshield_native16_v1",
                optimization_metrics=record.get("metrics"),
                feasibility={
                    "feasible": record.get("feasibility", {}).get("feasible", False),
                    "violations": [
                        {"metric": k, "value": v, "limit": 0}
                        for k, v in record.get("feasibility", {})
                        .get("normalized_violations", {})
                        .items()
                        if v > 0
                    ],
                },
            )
            s.add(
                SearchCandidate(
                    job_id=jid,
                    ordinal=ordinal,
                    configuration=dict(
                        record["config"],
                        algorithm=algorithm,
                        seed=seed,
                        n_estimators=(
                            record["config"].get("trees")
                            if algorithm != "interpretable"
                            else None
                        ),
                        feature_count=record["config"].get("features"),
                        classifier_family=algorithm,
                    ),
                    evidence=evidence,
                )
            )
            j.completed_candidates = ordinal + 1
        check()

    try:
        output = Path(artifacts) / ("native_" + jid)
        r = experiment(
            directory,
            output,
            job_options=request,
            checkpoint=check,
            on_candidate=candidate,
        )
        check()
        winner = min(
            r["results"],
            key=lambda a: (
                not a["selection"]["feasibility"]["feasible"],
                sum(a["selection"]["feasibility"]["normalized_violations"].values()),
                -a["selection"]["partial_auc"],
                a["selection"]["metrics"]["serialized_size_mb"],
            ),
        )
        with S.begin() as s:
            j = s.get(SearchJob, jid)
            j.state = "completed"
            candidates = list(
                s.scalars(
                    select(SearchCandidate)
                    .where(SearchCandidate.job_id == jid)
                    .order_by(SearchCandidate.ordinal)
                )
            )
            for c in candidates:
                matched = next(
                    (
                        v
                        for v in r["results"]
                        if c.configuration["algorithm"]
                        + "_"
                        + str(c.configuration["seed"])
                        == v["name"]
                        and c.evidence["ordinal"] == v["selection"]["ordinal"]
                    ),
                    None,
                )
                if matched:
                    c.evidence = dict(
                        c.evidence,
                        artifact_sha256=matched["artifact_sha256"],
                        native_artifact_name=matched["artifact"],
                        artifact_status="persisted_unqualified_native_winner",
                    )
            selected = next(
                c.ordinal
                for c in candidates
                if c.configuration["algorithm"] + "_" + str(c.configuration["seed"])
                == winner["name"]
                and c.evidence["ordinal"] == winner["selection"]["ordinal"]
            )
            front = [
                c.ordinal
                for c in candidates
                if not any(
                    o.evidence["selection_standardized_partial_auc"]
                    >= c.evidence["selection_standardized_partial_auc"]
                    and o.evidence["model_bytes"] <= c.evidence["model_bytes"]
                    and (
                        o.evidence["selection_standardized_partial_auc"]
                        > c.evidence["selection_standardized_partial_auc"]
                        or o.evidence["model_bytes"] < c.evidence["model_bytes"]
                    )
                    for o in candidates
                )
            ]
            j.result = dict(
                r,
                algorithm=request["algorithm"],
                representation="autoshield_native16_v1",
                diagnostic=winner["evaluation"],
                calibration_threshold=winner["threshold"],
                calibration_method="Separate benign maximum; strict >",
                unique_evaluations=j.completed_candidates,
                selected_ordinal=selected,
                selection_pareto_ordinals=front,
                selection_rule="Frozen selection-feasibility violation, partial AUC, selection model size; no final labels",
                qualification="NO QUALIFIED CANDIDATE",
                rejection_reasons=[
                    "Previously scored same-device development data",
                    "Collector-arrival validation and independent validation absent",
                ],
                native_artifact_subdirectory=output.name,
                scope="Native training-serving integration diagnostic; not a new independent study",
            )
    except Cancelled:
        with S.begin() as s:
            s.get(SearchJob, jid).state = "cancelled"
    except Exception as exc:
        with S.begin() as s:
            j = s.get(SearchJob, jid)
            j.state = "failed"
            j.error = type(exc).__name__ + ": " + str(exc)[:200]


def native_job_candidates(S, artifacts):
    from .native_registry import native_candidates

    output = []
    with S() as s:
        jobs = list(s.scalars(select(SearchJob).where(SearchJob.state == "completed").order_by(SearchJob.created.desc()).limit(20)))
        for j in jobs:
            if j.request.get("telemetry_profile") != "autoshield_native16_v1":
                continue
            name = j.result.get("native_artifact_subdirectory")
            if name != "native_" + j.id:
                raise ValueError("Native job artifact directory mismatch")
            output.extend(native_candidates(Path(artifacts) / name))
    return output
