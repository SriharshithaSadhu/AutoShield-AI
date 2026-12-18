"""Native-only verified dataset adapter and bounded experimental scoring.

Never calls the NF transform or permits automatic live promotion.
"""

from pathlib import Path
from io import BytesIO
import hashlib, json, time
import numpy as np
import joblib
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.feature_selection import mutual_info_classif
from sklearn.metrics import f1_score, roc_auc_score
from threadpoolctl import threadpool_limits
from autoshield.network.native import contract
from autoshield.optimization import Dimension, run_pareto_mopso
from autoshield.evaluation import expected_calibration_error
from .search import metrics


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class NativeDataset:
    def __init__(self, directory):
        self.directory = Path(directory).resolve()
        self.manifest = json.loads(
            (self.directory / "manifest.json").read_text(encoding="utf-8")
        )
        m = self.manifest
        protocol = json.loads(
            (self.directory / "protocol.json").read_text(encoding="utf-8")
        )
        if (
            m.get("profile") != "autoshield_native16_v1"
            or m.get("schema_sha256") != contract()["schema_sha256"]
            or m.get("protocol_sha256") != sha(self.directory / "protocol.json")
            or not m.get("admitted_for_experimental_training")
        ):
            raise ValueError("Native source/schema/protocol admission failed")
        if (
            protocol.get("representation") != m["profile"]
            or protocol.get("final_evaluation_independent_network") is not False
        ):
            raise ValueError("Invalid native protocol")
        self.protocol = protocol
        seen = set()
        uids = set()
        previous = -1
        for role in ("fit", "selection", "calibration", "evaluation"):
            info = m["partitions"][role]
            p = (self.directory / info["file"]).resolve()
            if p.parent != self.directory or sha(p) != info["sha256"]:
                raise ValueError("Native partition integrity/path failure")
            rows = [
                json.loads(line) for line in p.read_text(encoding="utf-8").splitlines()
            ]
            ids = {r["id"] for r in rows}
            groups = {r["connection_uid"] for r in rows}
            x = np.asarray([r["x"] for r in rows])
            y = np.asarray([r["y"] for r in rows])
            if (
                not rows
                or x.shape != (len(rows), 16)
                or not np.isfinite(x).all()
                or not np.isin(y, [0, 1]).all()
                or len(ids) != len(rows)
                or seen & ids
                or uids & groups
                or min(r["first_ns"] for r in rows) <= previous
            ):
                raise ValueError("Native chronology/group/schema/label failure")
            if len(set(y)) < 2:
                raise ValueError("Both classes required in each declared session")
            previous = max(r["last_ns"] for r in rows)
            seen |= ids
            uids |= groups

    def load(self, role):
        p = self.directory / self.manifest["partitions"][role]["file"]
        if sha(p) != self.manifest["partitions"][role]["sha256"]:
            raise ValueError("Partition changed since admission")
        rows = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines()]
        return (
            np.asarray([r["x"] for r in rows], dtype=np.float64),
            np.asarray([r["y"] for r in rows]),
            np.asarray([r["family"] for r in rows]),
            rows,
        )


class NativeModel:
    n_features_in_ = 16

    def __init__(self, estimator, indices, threshold=0):
        self.estimator = estimator
        self.indices = tuple(map(int, indices))
        self.threshold = float(threshold)

    def predict_proba(self, x):
        x = np.asarray(x, dtype=np.float64)
        if x.ndim != 2 or x.shape[1] != 16 or not np.isfinite(x).all():
            raise ValueError("Native16 vector required")
        return self.estimator.predict_proba(x[:, self.indices])

    def predict(self, x):
        return (self.predict_proba(x)[:, 1] > self.threshold).astype(int)


class BudgetStop(BaseException):
    pass


def experiment(
    directory, output, *, job_options=None, checkpoint=None, on_candidate=None
):
    ds = NativeDataset(directory)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    protocol = dict(ds.protocol)
    algorithms = ("interpretable", "fixed_tree", "random", "mopso")
    if job_options is not None:
        # Caller is the bounded server adapter; never alter the frozen file.
        protocol["seeds"] = [job_options["seed"]]
        protocol["unique_budget"] = job_options["candidate_budget"]
        protocol["runtime_limit_s"] = job_options["runtime_budget_s"]
        algorithms = (
            ("interpretable", "fixed_tree")
            if job_options["algorithm"] == "fixed_reference_bank"
            else (job_options["algorithm"],)
        )
    started = time.perf_counter()
    x, y, _, rows = ds.load("fit")
    sx, sy, sf, _ = ds.load("selection")
    cut = int(len(y) * 0.8)
    tx, ty = x[:cut], y[:cut]
    ix, iy = x[cut:], y[cut:]
    if not (iy == 0).any():
        raise ValueError("No benign internal train-tail operating calibration")
    winners = []
    searches = []
    with threadpool_limits(limits=1):
        for seed in protocol["seeds"]:
            ranking = np.argsort(-mutual_info_classif(tx, ty, random_state=seed))
            for algorithm in algorithms:
                if seed != protocol["seeds"][0] and algorithm in (
                    "interpretable",
                    "fixed_tree",
                ):
                    continue
                records = []
                models = {}
                seen = set()
                duplicate_proposals = 0
                attempts = 0
                dims = [
                    Dimension("trees", 16, 64, "int"),
                    Dimension("depth", 3, 8, "int"),
                    Dimension("features", 8, 16, "int"),
                    Dimension("balanced", 0, 1, "int"),
                ]

                def propose(config, cached):
                    nonlocal duplicate_proposals
                    if len(records) >= protocol["unique_budget"]:
                        raise BudgetStop()
                    duplicate_proposals += int(cached)

                def evaluate(config):
                    nonlocal attempts
                    if checkpoint is not None:
                        checkpoint()
                    if time.perf_counter() - started > protocol["runtime_limit_s"]:
                        raise BudgetStop()
                    attempts += 1
                    t = time.perf_counter()
                    indices = ranking[: config.get("features", 16)]
                    estimator = (
                        make_pipeline(
                            StandardScaler(),
                            LogisticRegression(max_iter=500, random_state=seed),
                        )
                        if algorithm == "interpretable"
                        else ExtraTreesClassifier(
                            n_estimators=config.get("trees", 32),
                            max_depth=config.get("depth", 5),
                            class_weight=(
                                "balanced" if config.get("balanced", 1) else None
                            ),
                            random_state=seed,
                            n_jobs=1,
                        )
                    )
                    try:
                        model = NativeModel(estimator, indices)
                        fit_started = time.perf_counter()
                        estimator.fit(tx[:, indices], ty)
                        fit_seconds = time.perf_counter() - fit_started
                        threshold = float(model.predict_proba(ix[iy == 0])[:, 1].max())
                        model.threshold = threshold
                        score = model.predict_proba(sx)[:, 1]
                        m = metrics(sy, score, threshold, sf)
                        latency = []
                        for _ in range(7):
                            t0 = time.perf_counter()
                            model.predict_proba(sx)
                            latency.append((time.perf_counter() - t0) * 1000 / len(sx))
                        b = BytesIO()
                        joblib.dump(model, b, compress=3)
                        size = len(b.getvalue()) / 2**20
                        fpr = m["fpr"]
                        recall = m["recall"]
                        violations = {
                            "recall": max(0, (0.5 - recall) / 0.5),
                            "fpr": max(0, (fpr - 0.001) / 0.001),
                            "size": max(0, (size - 1.5) / 1.5),
                            "latency": max(0, (max(latency) - 5) / 5),
                        }
                        record = {
                            "config": config,
                            "metrics": {
                                "weighted_f1": float(
                                    f1_score(
                                        sy,
                                        score > threshold,
                                        average="weighted",
                                        zero_division=0,
                                    )
                                ),
                                "macro_f1": float(
                                    f1_score(
                                        sy,
                                        score > threshold,
                                        average="macro",
                                        zero_division=0,
                                    )
                                ),
                                "top_label_ece": expected_calibration_error(
                                    sy, score > 0.5, np.column_stack((1 - score, score))
                                ),
                                "p95_latency_ms_per_row": float(
                                    np.percentile(latency, 95)
                                ),
                                "serialized_size_mb": size,
                                "mean_fit_seconds": fit_seconds,
                            },
                            "feasibility": {
                                "feasible": not any(violations.values()),
                                "normalized_violations": violations,
                            },
                            "selection": m,
                            "partial_auc": float(
                                roc_auc_score(sy, score, max_fpr=0.001)
                            ),
                            "threshold": threshold,
                            "selection_operating_policy": "Train-tail benign maximum; selection feasibility at this threshold, not 0.5",
                            "fit_s": fit_seconds,
                            "candidate_wall_s": time.perf_counter() - t,
                        }
                        models[len(records)] = model
                    except Exception as exc:
                        record = {
                            "config": config,
                            "error": type(exc).__name__ + ": " + str(exc),
                        }
                    record["ordinal"] = len(records)
                    records.append(record)
                    if on_candidate is not None:
                        on_candidate(algorithm, seed, record)
                    if "error" in record:
                        raise ValueError(record["error"])
                    return record

                if algorithm in ("interpretable", "fixed_tree"):
                    evaluate({"trees": 32, "depth": 5, "features": 16, "balanced": 1})
                elif algorithm == "random":
                    rng = np.random.default_rng(seed)
                    while len(records) < protocol["unique_budget"]:
                        config = {
                            d.name: d.decode(v)
                            for d, v in zip(dims, rng.random(len(dims)))
                        }
                        key = json.dumps(config, sort_keys=True)
                        if key in seen:
                            duplicate_proposals += 1
                            continue
                        seen.add(key)
                        evaluate(config)
                else:
                    try:
                        run_pareto_mopso(
                            evaluate,
                            dims,
                            particles=4,
                            iterations=32,
                            seed=seed,
                            archive_size=16,
                            on_proposal=propose,
                            output_path=output / f"mopso_{seed}.json",
                        )
                    except BudgetStop:
                        pass
                valid = [r for r in records if "error" not in r]
                if not valid:
                    raise ValueError("All native fits failed")
                winner = min(
                    valid,
                    key=lambda r: (
                        not r["feasibility"]["feasible"],
                        sum(r["feasibility"]["normalized_violations"].values()),
                        -r["partial_auc"],
                        r["metrics"]["serialized_size_mb"],
                        r["ordinal"],
                    ),
                )
                name = f"{algorithm}_{seed}"
                winners.append((name, models[winner["ordinal"]], winner))
                searches.append(
                    {
                        "name": name,
                        "unique_fits": len(records),
                        "fit_attempts": attempts,
                        "duplicate_proposals": duplicate_proposals,
                        "records": records,
                        "winner_ordinal": winner["ordinal"],
                    }
                )
        lock = {
            "protocol_sha256": ds.manifest["protocol_sha256"],
            "choices": [
                {"name": name, "configuration": r["config"], "ordinal": r["ordinal"]}
                for name, _, r in winners
            ],
        }
        (output / "selection_lock.json").write_text(json.dumps(lock, indent=2))
        if checkpoint is not None:
            checkpoint()
        cx, cy, _, _ = ds.load("calibration")
        calibration_choices = []
        for name, model, selection in winners:
            model.threshold = float(model.predict_proba(cx[cy == 0])[:, 1].max())
            artifact = output / (name + ".joblib")
            joblib.dump(model, artifact, compress=3)
            calibration_choices.append(
                {
                    "name": name,
                    "threshold": model.threshold,
                    "artifact_sha256": sha(artifact),
                    "configuration": selection["config"],
                    "method": "Separate benign maximum; strict >",
                }
            )
        (output / "calibration_lock.json").write_text(
            json.dumps(
                {
                    "manifest_sha256": sha(ds.directory / "manifest.json"),
                    "selection_lock_sha256": sha(output / "selection_lock.json"),
                    "choices": calibration_choices,
                    "job_options": job_options,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        # Final scoring begins only after selection AND thresholds are saved.
        ex, ey, ef, _ = ds.load("evaluation")
        results = []
        for name, model, selection in winners:
            score = model.predict_proba(ex)[:, 1]
            m = metrics(ey, score, model.threshold, ef)
            timings = []
            for _ in range(12):
                t = time.perf_counter()
                model.predict_proba(ex)
                timings.append((time.perf_counter() - t) * 1000 / len(ex))
            artifact = output / (name + ".joblib")
            locked = next(v for v in calibration_choices if v["name"] == name)
            if sha(artifact) != locked["artifact_sha256"]:
                raise ValueError("Native model changed after calibration lock")
            reloaded = joblib.load(artifact)
            assert np.array_equal(reloaded.predict_proba(ex), model.predict_proba(ex))
            pre = []
            for _ in range(12):
                t = time.perf_counter()
                np.ascontiguousarray(ex, dtype=np.float64)
                pre.append((time.perf_counter() - t) * 1000 / len(ex))
            compliance = (
                m["recall"] >= 0.5
                and m["fpr"] <= 0.001
                and artifact.stat().st_size <= 1.5 * 2**20
                and np.percentile(timings, 95) <= 5
            )
            results.append(
                {
                    "name": name,
                    "threshold": model.threshold,
                    "evaluation": m,
                    "artifact": artifact.name,
                    "artifact_sha256": sha(artifact),
                    "model_bytes": artifact.stat().st_size,
                    "cached_feature_array_preprocessing_p95_ms_per_row": float(
                        np.percentile(pre, 95)
                    ),
                    "inference_p95_ms_per_row": float(np.percentile(timings, 95)),
                    "reload_scores_identical": True,
                    "observed_operating_compliance": bool(compliance),
                    "qualification": "NO QUALIFIED CANDIDATE: same-source subset only; no independent network or live arrival validation",
                    "selection": selection,
                }
            )
    report = {
        "protocol_sha256": ds.manifest["protocol_sha256"],
        "dataset_manifest_sha256": sha(ds.directory / "manifest.json"),
        "selection_lock_sha256": sha(output / "selection_lock.json"),
        "calibration_lock_sha256": sha(output / "calibration_lock.json"),
        "results": results,
        "searches": searches,
        "job_options": job_options,
        "wall_s": time.perf_counter() - started,
        "scope": "Native16 admitted labeled subset only, not whole-source attack recall; repeated frames retained. Two predeclared seeds, no optimizer-superiority claim. No live promotion.",
    }
    (output / "results.json").write_text(json.dumps(report, indent=2))
    return report
