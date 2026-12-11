"""Application adapter for the existing feasibility-first research MOPSO.

Retains its six objectives and swarm dynamics. Separate final calibration is
never opened during candidate search. Random search shares the same decoder,
initial proposals, evaluator, partitions and unique-evaluation budget.
"""

from pathlib import Path
from io import BytesIO
import hashlib, json, time, uuid
import importlib.metadata, platform, sys
import numpy as np
import joblib, psutil
from sqlalchemy import update
from threadpoolctl import threadpool_limits
from autoshield.optimization import Dimension, run_pareto_mopso
from autoshield.evaluation import evaluate_fitted_model, pareto_front
from autoshield.scoring import scores
from .search import load_partition, metrics, checkpoint, Cancelled, file_hash
from .search_model import FeatureSubsetModel
from .search_contract import SearchRequest, specification
from .store import SearchJob, SearchCandidate, Audit


class StopSearch(BaseException):
    """Escapes the research optimizer's per-candidate Exception handler."""

    def __init__(self, reason):
        self.reason = reason


def dimensions(req):
    result = [
        Dimension("n_estimators", 16, 64, "int"),
        Dimension("max_depth", 3, 8, "int"),
        Dimension("min_samples_leaf", 1, 10, "int"),
        Dimension("balanced", 0, 1, "int"),
    ]
    if len(req.classifiers) > 1:
        result.insert(0, Dimension("family", 0, len(req.classifiers) - 1, "int"))
    if req.feature_min < req.feature_max:
        result.append(
            Dimension("feature_count", req.feature_min, req.feature_max, "int")
        )
    return result


def run_moo_search(jid, S, directory: Path, artifacts: Path):
    from sklearn.feature_selection import mutual_info_classif
    from sklearn.metrics import roc_auc_score

    started = time.perf_counter()
    process = psutil.Process()
    records = []
    models = {}
    attempts = 0
    duplicates = 0
    proposals = 0
    try:
        with S.begin() as s:
            changed = s.execute(
                update(SearchJob)
                .where(SearchJob.id == jid, SearchJob.state == "queued")
                .values(state="running")
            )
            if not changed.rowcount:
                raise Cancelled()
            req = SearchRequest.model_validate(s.get(SearchJob, jid).request)
            s.add(
                Audit(
                    kind="search_started",
                    detail={
                        "job_id": jid,
                        "algorithm": req.algorithm,
                        "unique_budget": req.candidate_budget,
                    },
                )
            )
        uuid.UUID(jid)
        artifacts.mkdir(parents=True, exist_ok=True)

        def guard():
            try:
                checkpoint(S, jid)
            except Cancelled:
                raise StopSearch("operator_cancellation")
            if time.perf_counter() - started > req.runtime_budget_s:
                raise StopSearch("runtime_limit")
            if process.memory_info().rss > req.memory_budget_mib * 1024**2:
                raise StopSearch("process_rss_limit")

        guard()
        manifest = json.loads((directory / "manifest.json").read_text())
        if manifest.get("boundaries") != specification()["partition_boundaries"]:
            raise ValueError("Unsupported chronological cache")
        features = manifest["features"]
        from autoshield.runtime import RAW_FIELDS

        if len(set(features)) != len(features) or not set(RAW_FIELDS).issubset(
            features
        ):
            raise ValueError("Missing or ambiguous named input features")
        train = load_partition(directory, "train", req.fit_rows, req.seed, features)
        selection = load_partition(
            directory, "tune", req.validation_rows, req.seed + 1, features
        )
        if (
            train["row"].max() >= selection["row"].min()
            or len(np.unique(train["y"])) != 2
            or len(np.unique(selection["y"])) != 2
        ):
            raise ValueError("Invalid chronological class support")
        guard()
        with threadpool_limits(limits=1):
            ig = mutual_info_classif(train["x"], train["y"], random_state=req.seed)
        rank = np.lexsort((np.arange(14), -ig))
        cache = {}
        dims = dimensions(req)

        def evaluate(proposal):
            nonlocal attempts, duplicates, proposals
            guard()
            config = {
                **proposal,
                "family": int(proposal.get("family", 0)),
                "feature_count": int(proposal.get("feature_count", req.feature_min)),
            }
            key = json.dumps(config, sort_keys=True)
            if req.algorithm == "random":
                proposals += 1
            if key in cache:
                if req.algorithm == "random":
                    duplicates += 1
                return cache[key]
            if len(records) >= req.candidate_budget:
                raise StopSearch("candidate_budget")
            ordinal = len(records)
            attempts += 1
            family = req.classifiers[config["family"]]
            indices = rank[: config["feature_count"]]
            fit_start = time.perf_counter()
            try:
                common = dict(
                    n_estimators=config["n_estimators"],
                    max_depth=config["max_depth"],
                    random_state=req.seed,
                    n_jobs=1,
                    class_weight="balanced" if config["balanced"] else None,
                )
                if family == "lightgbm":
                    from lightgbm import LGBMClassifier

                    base = LGBMClassifier(
                        **common,
                        num_leaves=min(31, 2 ** config["max_depth"]),
                        min_child_samples=config["min_samples_leaf"],
                        learning_rate=0.08,
                        verbosity=-1,
                    )
                else:
                    from sklearn.ensemble import ExtraTreesClassifier

                    base = ExtraTreesClassifier(
                        **common, min_samples_leaf=config["min_samples_leaf"]
                    )
                with threadpool_limits(limits=1):
                    base.fit(train["x"][:, indices], train["y"])
                    fit_s = time.perf_counter() - fit_start
                    model = FeatureSubsetModel(base, indices)
                    m = evaluate_fitted_model(
                        model,
                        selection["x"],
                        selection["y"],
                        warmup_runs=1,
                        benchmark_runs=5,
                    )
                    ss = scores(model, selection["x"])
                m["mean_fit_seconds"] = fit_s
                measured = metrics(selection["y"], ss, 0.5, selection["family"])
                pauc = float(
                    roc_auc_score(selection["y"], ss, max_fpr=req.constraints.max_fpr)
                )
                buffer = BytesIO()
                joblib.dump(model, buffer, compress=0)
                blob = buffer.getvalue()
                violations = []
                normalized = {}
                for name, observed, limit, lower in [
                    ("recall", measured["recall"], req.constraints.min_recall, True),
                    ("fpr", measured["fpr"], req.constraints.max_fpr, False),
                    (
                        "model_mib",
                        len(blob) / 1024**2,
                        req.constraints.max_model_mib,
                        False,
                    ),
                    (
                        "batch_p95_ms_per_row",
                        m["p95_latency_ms_per_row"],
                        req.constraints.max_batch_p95_ms_per_row,
                        False,
                    ),
                ]:
                    normalized[name] = (
                        1.0
                        if observed is None
                        else max(0.0, limit - observed if lower else observed - limit)
                        / max(abs(limit), 1e-12)
                    )
                    if observed is None or (
                        observed < limit if lower else observed > limit
                    ):
                        violations.append(
                            {"metric": name, "value": observed, "limit": limit}
                        )
                feasibility = {
                    "decision_threshold": 0.5,
                    "scope": "Selection-period constraints at threshold 0.5 only; not feasibility of the later calibrated operating point or deployment qualification",
                    "feasible": not violations,
                    "violations": violations,
                    "normalized_violations": normalized,
                    "selection_constraints": req.constraints.model_dump(),
                    "constraints": {
                        "min_weighted_f1": 0,
                        "max_p95_latency_ms_per_row": req.constraints.max_batch_p95_ms_per_row,
                        "max_serialized_size_mb": req.constraints.max_model_mib,
                    },
                }
                record = {
                    "config": dict(proposal),
                    "metrics": m,
                    "feasibility": feasibility,
                    "metadata": {"ordinal": ordinal},
                }
                name = f"{jid}_{ordinal}.joblib"
                target = artifacts / name
                tmp = target.with_suffix(".tmp")
                tmp.write_bytes(blob)
                tmp.replace(target)
                evidence = dict(
                    selection_standardized_partial_auc=pauc,
                    partial_auc_max_fpr=req.constraints.max_fpr,
                    model_bytes=len(blob),
                    fit_s=fit_s,
                    selection_metrics=measured,
                    optimization_metrics=m,
                    feasibility=feasibility,
                    artifact_filename=name,
                    artifact_sha256=hashlib.sha256(blob).hexdigest(),
                    selected_feature_indices=indices.tolist(),
                    feature_selection="Train-only mutual information top-k",
                    classifier_family=family,
                    feature_representation="flow14",
                    deployment_eligible=False,
                    stage="selection",
                    rss_after_evaluation_bytes=process.memory_info().rss,
                )
                models[ordinal] = model
                cache[key] = record
            except Exception as exc:
                evidence = {
                    "error": type(exc).__name__ + ": " + str(exc),
                    "classifier_family": family,
                    "stage": "selection",
                    "deployment_eligible": False,
                }
                record = {"config": dict(proposal), "error": evidence["error"]}
                cache[key] = record
            records.append(record)
            with S.begin() as s:
                s.add(
                    SearchCandidate(
                        job_id=jid,
                        ordinal=ordinal,
                        configuration={**config, "classifier_family": family},
                        evidence=evidence,
                    )
                )
                j = s.get(SearchJob, jid)
                j.completed_candidates = len(records)
                j.result = {
                    "algorithm": req.algorithm,
                    "stage": "search",
                    "unique_evaluations": len(records),
                    "duplicate_proposals": duplicates,
                    "proposal_calls": proposals,
                    "feature_ranking_train_only": rank.tolist(),
                    "contract": specification(),
                }
            guard()
            if "error" in record:
                raise ValueError(record["error"])
            return record

        def observe_proposal(config, cached):
            nonlocal proposals, duplicates
            guard()
            if len(records) >= req.candidate_budget:
                raise StopSearch("candidate_budget")
            proposals += 1
            duplicates += int(cached)

        with threadpool_limits(limits=1):
            try:
                if req.algorithm == "mopso":
                    outcome = run_pareto_mopso(
                        evaluate,
                        dims,
                        particles=min(4, req.candidate_budget),
                        iterations=req.candidate_budget * 4,
                        seed=req.seed,
                        archive_size=32,
                        output_path=artifacts / (jid + "_swarm.json"),
                        on_proposal=observe_proposal,
                    )
                    iteration_log = outcome["iteration_log"]
                else:
                    rng = np.random.default_rng(req.seed)
                    iteration_log = []
                    for _ in range(req.candidate_budget * 100):
                        proposal = {
                            d.name: d.decode(v)
                            for d, v in zip(dims, rng.random(len(dims)))
                        }
                        try:
                            evaluate(proposal)
                        except ValueError:
                            pass
                        if len(records) >= req.candidate_budget:
                            break
            except StopSearch as stop:
                if stop.reason != "candidate_budget":
                    raise
                saved = artifacts / (jid + "_swarm.json")
                iteration_log = (
                    json.loads(saved.read_text()).get("iteration_log", [])
                    if saved.is_file()
                    else []
                )
            valid = [r for r in records if "metrics" in r]
            if not valid:
                raise ValueError("All candidates failed")
            front = pareto_front(valid)
            ordinals = [r["metadata"]["ordinal"] for r in front]
            # Lock a deployable-search-feasible winner first; ranking is a tie
            # rule after the six-objective front, not an optimizer superiority claim.
            with S() as s:
                rows = list(s.query(SearchCandidate).filter_by(job_id=jid))
                by_ordinal = {r.ordinal: r.evidence for r in rows}
            winner = max(
                ordinals,
                key=lambda i: (
                    by_ordinal[i]["selection_standardized_partial_auc"],
                    -by_ordinal[i]["model_bytes"],
                    -i,
                ),
            )
            model = models[winner]
            with S.begin() as s:
                s.get(SearchJob, jid).result = {
                    **s.get(SearchJob, jid).result,
                    "selected_ordinal": winner,
                    "selection_pareto_ordinals": ordinals,
                    "stage": "winner_locked",
                }
            guard()
            calibration = load_partition(
                directory, "calibration", 5000, req.seed + 2, features
            )
            if (
                not (calibration["y"] == 0).all()
                or selection["row"].max() >= calibration["row"].min()
            ):
                raise ValueError("Invalid independent calibration partition")
            threshold = float(scores(model, calibration["x"]).max())
            diagnostic = load_partition(
                directory, "evaluation", req.validation_rows, req.seed + 3, features
            )
            if calibration["row"].max() >= diagnostic["row"].min():
                raise ValueError("Diagnostic/calibration overlap")
            measured = metrics(
                diagnostic["y"],
                scores(model, diagnostic["x"]),
                threshold,
                diagnostic["family"],
            )
            guard()
        result = dict(
            algorithm=req.algorithm,
            contract=specification(),
            stage="completed",
            selected_ordinal=winner,
            selection_pareto_ordinals=ordinals,
            selection_rule="Feasibility-first original six-objective nondominated front, then selection partial AUC, smaller artifact, ordinal. When no feasible candidate exists, all frontier choices remain unqualified.",
            unique_evaluations=len(records),
            duplicate_proposals=duplicates,
            proposal_calls=proposals,
            fit_attempts=attempts,
            requested_unique_budget=req.candidate_budget,
            budget_filled=len(records) == req.candidate_budget,
            optimizer_iteration_log=iteration_log,
            feature_ranking_train_only=rank.tolist(),
            train_rows=len(train["y"]),
            selection_rows=len(selection["y"]),
            calibration_rows=len(calibration["y"]),
            calibration_threshold=threshold,
            selection_feasibility_threshold=0.5,
            operating_point_scope="Diagnostic metrics use the separate calibrated threshold; selection feasibility must not be transferred across thresholds",
            calibration_method="Maximum separate benign score; strict score > threshold",
            diagnostic=measured,
            deployment_state="NO QUALIFIED CANDIDATE",
            rejection_reasons=[
                "Development diagnostics are not independent network validation.",
                "Feature-selection model lacks full application equivalence and target deployment resource qualification.",
                "Calibration exchangeability/stationarity assumptions unverified.",
            ]
            + (
                ["Development detection operating point fails requested limits."]
                if measured["fpr"] is None
                or measured["fpr"] > req.constraints.max_fpr
                or measured["recall"] is None
                or measured["recall"] < req.constraints.min_recall
                else []
            ),
            statistical_guarantee="NOT CERTIFIED",
            source_cache_sha256={
                n: v["source_sha256"]
                for n, v in [
                    ("train", train),
                    ("tune", selection),
                    ("calibration", calibration),
                    ("evaluation", diagnostic),
                ]
            },
            partition_row_ranges={
                n: [int(v["row"].min()), int(v["row"].max())]
                for n, v in [
                    ("fit", train),
                    ("selection", selection),
                    ("calibration", calibration),
                    ("development_diagnostic", diagnostic),
                ]
            },
            wall_s=time.perf_counter() - started,
            environment={
                "python": sys.version,
                "os": platform.platform(),
                "processor": platform.processor(),
                "packages": {
                    name: importlib.metadata.version(name)
                    for name in ["numpy", "scikit-learn", "lightgbm", "joblib"]
                },
            },
            source_manifest_sha256=file_hash(directory / "manifest.json"),
            evaluator_source_sha256=file_hash(Path(__file__)),
            optimizer_source_sha256=file_hash(
                Path(__file__).resolve().parents[1] / "optimization.py"
            ),
            scope="Previously explored NF development only. No protected data, live qualification or optimizer superiority claim.",
        )
        with S.begin() as s:
            changed = s.execute(
                update(SearchJob)
                .where(SearchJob.id == jid, SearchJob.state == "running")
                .values(state="completed", result=result)
            )
            if not changed.rowcount:
                raise Cancelled()
            s.add(
                Audit(
                    kind="search_completed",
                    detail={
                        "job_id": jid,
                        "algorithm": req.algorithm,
                        "unique_evaluations": len(records),
                    },
                )
            )
    except (Cancelled, StopSearch) as exc:
        with S.begin() as s:
            j = s.get(SearchJob, jid)
            cancelled = (
                isinstance(exc, Cancelled) or exc.reason == "operator_cancellation"
            )
            j.state = "cancelled" if cancelled else "limited"
            j.result = {
                **j.result,
                "stop_reason": "operator_cancellation" if cancelled else exc.reason,
                "wall_s": time.perf_counter() - started,
            }
            s.add(
                Audit(
                    kind="search_stopped",
                    detail={
                        "job_id": jid,
                        "state": j.state,
                        "reason": j.result["stop_reason"],
                    },
                )
            )
    except Exception as exc:
        import logging

        logging.getLogger(__name__).exception("MOO job failed")
        with S.begin() as s:
            j = s.get(SearchJob, jid)
            j.state = "failed"
            j.error = (
                f"{type(exc).__name__}: bounded optimizer failed; inspect local logs."
            )
            s.add(
                Audit(
                    kind="search_failed",
                    detail={"job_id": jid, "error_type": type(exc).__name__},
                )
            )
