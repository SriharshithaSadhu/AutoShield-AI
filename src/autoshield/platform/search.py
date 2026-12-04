"""Bounded chronological reference search, not a new optimizer or deployment gate.

Search uses train/tune only. After a deterministic selection rule is locked,
calibration sets a threshold and evaluation is a development diagnostic only.
The protected UNSW network is outside this data adapter.
"""

from pathlib import Path
from io import BytesIO
import hashlib, json, time
import numpy as np
from threadpoolctl import threadpool_limits
from autoshield.features import transform
from autoshield.scoring import scores
from .store import SearchJob, SearchCandidate, Audit
from .catalog import CONSTRAINTS
from sqlalchemy import update

BANK = (
    dict(n_estimators=32, num_leaves=15, max_depth=5, learning_rate=0.1),
    dict(n_estimators=64, num_leaves=31, max_depth=7, learning_rate=0.05),
)


class Cancelled(Exception):
    pass


class SearchLimited(Exception):
    pass


def file_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def checkpoint(S, jid):
    with S() as s:
        j = s.get(SearchJob, jid)
        if j.state == "cancel_requested":
            raise Cancelled()


def load_partition(directory, name, limit, seed, features):
    with np.load(directory / (name + ".npz"), allow_pickle=False) as z:
        rows = z["row"]
        bounds = {
            "train": (0, 13760005),
            "tune": (13760005, 16060007),
            "calibration": (16060007, 18360007),
            "evaluation": (18360007, 27520260),
        }
        lo, hi = bounds[name]
        if (
            len(rows) == 0
            or (np.diff(rows) <= 0).any()
            or rows.min() < lo
            or rows.max() >= hi
        ):
            raise ValueError("Invalid partition row identities")
        indices = np.sort(
            np.random.default_rng(seed).choice(
                len(rows), min(limit, len(rows)), replace=False
            )
        )
        raw = z["x"][indices]
        if raw.ndim!=2 or raw.shape[1]!=len(features) or len(set(features))!=len(features):raise ValueError('Ambiguous cache column mapping')
        y = z["y"][indices]
        row = rows[indices]
        family = z["family"][indices] if "family" in z else None
    if not np.isfinite(raw).all() or not np.isin(y, [0, 1]).all():
        raise ValueError("Invalid source values")
    return dict(
        x=transform(raw, features, "physical14"),
        y=y,
        row=row,
        family=family,
        source_sha256=file_hash(directory / (name + ".npz")),
    )


def metrics(y, score, threshold, family=None):
    from sklearn.metrics import precision_score, f1_score

    predicted = score > threshold
    b = int((y == 0).sum())
    a = int((y == 1).sum())
    fp = int(predicted[y == 0].sum())
    tp = int(predicted[y == 1].sum())
    windows = []
    for ix in np.array_split(np.arange(len(y)), 10):
        benign = int((y[ix] == 0).sum())
        if benign >= 20:
            windows.append(float(predicted[ix][y[ix] == 0].mean()))
    return dict(
        rows=len(y),
        benign=b,
        attacks=a,
        fp=fp,
        tp=tp,
        fpr=fp / b if b else None,
        recall=tp / a if a else None,
        precision=float(precision_score(y, predicted, zero_division=0)),
        f1=float(f1_score(y, predicted, zero_division=0)),
        worst_supported_10block_fpr=max(windows) if windows else None,
        window_definition="Ten chronological sample blocks, each requiring >=20 benign samples. Not fixed-duration capture windows.",
        family_recall=(
            {
                str(f): dict(
                    rows=int(((family == f) & (y == 1)).sum()),
                    recall=float(predicted[(family == f) & (y == 1)].mean()),
                )
                for f in np.unique(family[y == 1])
            }
            if family is not None
            else None
        ),
    )


def run_search(jid, S, directory: Path, artifact_directory: Path | None = None):
    import joblib
    from lightgbm import LGBMClassifier
    from sklearn.metrics import roc_auc_score
    from .catalog import ROOT
    import uuid, importlib.metadata

    artifacts = artifact_directory or ROOT / "platform_state/candidates"

    started = time.perf_counter()
    try:
        with S.begin() as s:
            changed = s.execute(
                update(SearchJob)
                .where(SearchJob.id == jid, SearchJob.state == "queued")
                .values(state="running")
            )
            if not changed.rowcount:
                raise Cancelled()
            j = s.get(SearchJob, jid)
            request = dict(j.request)
            s.add(
                Audit(
                    kind="search_started",
                    detail={
                        "job_id": jid,
                        "algorithm": "fixed_reference_bank",
                        "budget": request["candidate_budget"],
                    },
                )
            )

        def check():
            checkpoint(S, jid)
            import psutil

            if time.perf_counter() - started > request.get("runtime_budget_s", 120):
                raise SearchLimited("runtime_limit")
            if (
                psutil.Process().memory_info().rss
                > request.get("memory_budget_mib", 768) * 1024**2
            ):
                raise SearchLimited("process_rss_limit")

        check()
        manifest_path = directory / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        features = manifest["features"]
        # Dataset adapter is deliberately limited to the existing NF cache contract.
        if manifest.get("boundaries") != [0, 13760005, 16060007, 18360007, 27520260]:
            raise ValueError("Unsupported cache provenance")
        train = load_partition(
            directory, "train", request["fit_rows"], request["seed"], features
        )
        selection = load_partition(
            directory, "tune", request["validation_rows"], request["seed"] + 1, features
        )
        if len(np.unique(train["y"])) != 2 or len(np.unique(selection["y"])) != 2:
            raise ValueError("Both classes required in fit and selection windows")
        if train["row"].max() >= selection["row"].min():
            raise ValueError("Chronological fitting/selection overlap")
        candidates = []
        with threadpool_limits(limits=1):
            for ordinal, config in enumerate(BANK[: request["candidate_budget"]]):
                check()
                fit_start = time.perf_counter()
                model = LGBMClassifier(
                    **config, verbosity=-1, random_state=request["seed"], n_jobs=1
                )
                model.fit(train["x"], train["y"])
                fit_s = time.perf_counter() - fit_start
                score = scores(model, selection["x"])
                pauc = float(roc_auc_score(selection["y"], score, max_fpr=0.001))
                buffer = BytesIO()
                joblib.dump(model, buffer, compress=0)
                size = len(buffer.getvalue())
                check()
                # Only generated identifiers can become local artifact names.
                # These artifacts are never admitted to the deployed registry.
                uuid.UUID(jid)
                artifacts.mkdir(parents=True, exist_ok=True)
                artifact_name = f"{jid}_{ordinal}.joblib"
                target = artifacts / artifact_name
                temporary = target.with_suffix(".tmp")
                temporary.write_bytes(buffer.getvalue())
                temporary.replace(target)
                evidence = dict(
                    selection_standardized_partial_auc=pauc,
                    partial_auc_max_fpr=0.001,
                    model_bytes=size,
                    fit_s=fit_s,
                    artifact_filename=artifact_name,
                    artifact_sha256=hashlib.sha256(buffer.getvalue()).hexdigest(),
                    artifact_status="persisted_unqualified_research_model",
                    stage="selection",
                    deployment_eligible=False,
                    scope="Chronological development selection only; standardized partial AUC is not recall at a deployed threshold.",
                )
                with S.begin() as s:
                    s.add(
                        SearchCandidate(
                            job_id=jid,
                            ordinal=ordinal,
                            configuration=config,
                            evidence=evidence,
                        )
                    )
                    j = s.get(SearchJob, jid)
                    j.completed_candidates = ordinal + 1
                candidates.append((model, pauc, size, ordinal))
            # Predeclared lexicographic reference rule. No calibration/evaluation
            # labels influence candidate selection. This is not an MOO optimizer.
            winner = max(candidates, key=lambda c: (c[1], -c[2], -c[3]))
            pareto_ordinals = [
                c[3]
                for c in candidates
                if not any(
                    other[1] >= c[1]
                    and other[2] <= c[2]
                    and (other[1] > c[1] or other[2] < c[2])
                    for other in candidates
                )
            ]
            check()
            with S.begin() as s:
                j = s.get(SearchJob, jid)
                j.result = {
                    "selected_ordinal": winner[3],
                    "selection_rule": "Highest standardized partial AUC at 0.1% FPR; smaller serialized model, then earlier ordinal break ties.",
                }
            calibration = load_partition(
                directory, "calibration", 5000, request["seed"] + 2, features
            )
            if (
                not (calibration["y"] == 0).all()
                or selection["row"].max() >= calibration["row"].min()
            ):
                raise ValueError("Invalid separate benign calibration period")
            threshold = float(scores(winner[0], calibration["x"]).max())
            # Maximum benign score: zero empirical calibration alarms under >.
            # The IID zero-error bound is conditional, not a certificate for this
            # dependent, shifted traffic. Do not call it an unconditional guarantee.
            diagnostic = load_partition(
                directory,
                "evaluation",
                request["validation_rows"],
                request["seed"] + 3,
                features,
            )
            if calibration["row"].max() >= diagnostic["row"].min():
                raise ValueError("Calibration/development diagnostic overlap")
            check()
            measured = metrics(
                diagnostic["y"],
                scores(winner[0], diagnostic["x"]),
                threshold,
                diagnostic["family"],
            )
            reasons = [
                "Chronological development diagnostics are not independent network validation.",
                "Deployment runtime and memory qualification not completed.",
                "Calibration independence/stationarity assumptions are not established.",
            ]
            if measured["fpr"] is None or measured["fpr"] > CONSTRAINTS["max_fpr"]:
                reasons.append(
                    "Development FPR fails original 0.1% cap or lacks benign support."
                )
            if (
                measured["recall"] is None
                or measured["recall"] < CONSTRAINTS["min_recall"]
            ):
                reasons.append(
                    "Development recall fails original 50% floor or lacks attack support."
                )
            result = dict(
                selected_ordinal=winner[3],
                selection_pareto_ordinals=pareto_ordinals,
                selection_rule="Highest standardized partial AUC, then smaller model, then ordinal.",
                train_rows=len(train["y"]),
                selection_rows=len(selection["y"]),
                calibration_rows=len(calibration["y"]),
                partition_row_ranges={
                    k: [int(v["row"].min()), int(v["row"].max())]
                    for k, v in [
                        ("fit", train),
                        ("selection", selection),
                        ("calibration", calibration),
                        ("development_diagnostic", diagnostic),
                    ]
                },
                calibration_threshold=threshold,
                calibration_method="Maximum benign score; decision score > threshold",
                conditional_iid_zero_error_fpr_bound=1
                - 0.05 ** (1 / len(calibration["y"])),
                statistical_guarantee="NOT CERTIFIED: dependent/shifted sample assumptions unverified",
                diagnostic=measured,
                deployment_state="NO QUALIFIED CANDIDATE",
                rejection_reasons=reasons,
                wall_s=time.perf_counter() - started,
                source_manifest_sha256=hashlib.sha256(
                    manifest_path.read_bytes()
                ).hexdigest(),
                environment={
                    name: importlib.metadata.version(name)
                    for name in ["numpy", "lightgbm", "scikit-learn", "joblib"]
                },
                source_cache_sha256={
                    name: part["source_sha256"]
                    for name, part in [
                        ("train", train),
                        ("tune", selection),
                        ("calibration", calibration),
                        ("evaluation", diagnostic),
                    ]
                },
                scope="Existing NF-ToN-IoT-v3 development caches only; evaluation cache was explored historically. No protected UNSW rows, new algorithm claim, independent validation or automatic deployment.",
            )
            check()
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
                            "selected_ordinal": winner[3],
                            "deployment_state": "NO QUALIFIED CANDIDATE",
                        },
                    )
                )
    except SearchLimited as exc:
        with S.begin() as s:
            j = s.get(SearchJob, jid)
            j.state = "limited"
            j.result = {**j.result, "stop_reason": str(exc)}
            s.add(
                Audit(kind="search_stopped", detail={"job_id": jid, "reason": str(exc)})
            )
    except Cancelled:
        with S.begin() as s:
            j = s.get(SearchJob, jid)
            j.state = "cancelled"
            s.add(Audit(kind="search_cancelled", detail={"job_id": jid}))
    except Exception as exc:
        import logging

        logging.getLogger(__name__).exception("Reference search %s failed", jid)
        with S.begin() as s:
            j = s.get(SearchJob, jid)
            j.state = "failed"
            j.error = f"{type(exc).__name__}: invalid cache or search failure; inspect server logs."
            s.add(
                Audit(
                    kind="search_failed",
                    detail={"job_id": jid, "error_type": type(exc).__name__},
                )
            )
