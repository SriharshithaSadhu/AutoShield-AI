"""Small engineering fixtures verify optimizer integration, not IDS quality."""

import pytest, joblib, numpy as np
from fastapi.testclient import TestClient
from test_search_jobs import cache, TOKEN, HEADERS
from autoshield.platform.api import create_app
from autoshield.platform import moo_search
from autoshield.platform.store import SearchJob
from autoshield.scoring import scores
from autoshield.runtime import RAW_FIELDS


def test_named_superset_mapping_preserves_physical_features(cache, tmp_path):
    from autoshield.platform.search import load_partition

    original = load_partition(cache, "train", 500, 42, list(RAW_FIELDS))
    d = tmp_path / "permuted"
    d.mkdir()
    permuted = list(reversed(RAW_FIELDS)) + ["unused_exporter_column"]
    with np.load(cache / "train.npz", allow_pickle=False) as z:
        arrays = {n: z[n] for n in z.files}
        arrays["x"] = np.column_stack(
            [arrays["x"][:, ::-1], np.full(len(arrays["y"]), 99)]
        )
    np.savez_compressed(d / "train.npz", **arrays)
    np.testing.assert_array_equal(
        original["x"], load_partition(d, "train", 500, 42, permuted)["x"]
    )


def test_memory_budget_stops_before_any_data(cache, tmp_path, monkeypatch):
    from types import SimpleNamespace

    app = create_app(
        "sqlite:///" + str(tmp_path / "limited.db"),
        TOKEN,
        search_directory=cache,
        artifact_directory=tmp_path / "artifacts",
        search_execution="inline_test",
    )
    monkeypatch.setattr(
        moo_search.psutil,
        "Process",
        lambda: SimpleNamespace(memory_info=lambda: SimpleNamespace(rss=2**40)),
    )

    def forbidden(*args):
        raise AssertionError("Over-budget job opened data")

    monkeypatch.setattr(moo_search, "load_partition", forbidden)
    with TestClient(app) as c:
        r = c.post(
            "/api/searches",
            headers=HEADERS,
            json={"algorithm": "random", "candidate_budget": 4},
        )
        data = c.get("/api/searches/" + r.json()["id"], headers=HEADERS).json()
        assert (
            data["job"]["state"] == "limited"
            and data["job"]["result"]["stop_reason"] == "process_rss_limit"
        )
        assert not data["candidates"]


def test_research_proposal_hook_counts_duplicates_without_refits():
    from autoshield.optimization import Dimension, run_pareto_mopso

    calls = []
    proposals = []

    def evaluate(c):
        calls.append(c)
        return {
            "metrics": {
                "weighted_f1": 0.8,
                "macro_f1": 0.8,
                "top_label_ece": 0.1,
                "p95_latency_ms_per_row": 0.01,
                "serialized_size_mb": 0.1,
            },
            "feasibility": {
                "feasible": True,
                "constraints": {
                    "min_weighted_f1": 0,
                    "max_p95_latency_ms_per_row": 5,
                    "max_serialized_size_mb": 1.5,
                },
            },
        }

    run_pareto_mopso(
        evaluate,
        [Dimension("k", 0, 1, "int")],
        particles=4,
        iterations=2,
        on_proposal=lambda c, cached: proposals.append(cached),
    )
    assert len(proposals) == 8 and sum(not x for x in proposals) == len(calls) <= 2


def test_explicit_fpr_violation_is_respected_by_archive_and_swarm():
    import copy
    from autoshield.optimization import _dominates
    from autoshield.evaluation import pareto_front

    a = {
        "config": {"name": "lower violation"},
        "metrics": {
            "weighted_f1": 0.8,
            "macro_f1": 0.8,
            "top_label_ece": 0.1,
            "p95_latency_ms_per_row": 0.01,
            "serialized_size_mb": 0.1,
        },
        "feasibility": {
            "feasible": False,
            "normalized_violations": {"fpr": 1, "recall": 0, "size": 0, "latency": 0},
        },
    }
    b = copy.deepcopy(a)
    b["config"]["name"] = "larger violation"
    b["feasibility"]["normalized_violations"]["fpr"] = 10
    assert _dominates(a, b) and pareto_front([a, b]) == [a]


@pytest.mark.parametrize("algorithm", ["mopso", "random"])
def test_real_optimizer_stage_separation_and_artifact(
    cache, tmp_path, monkeypatch, algorithm
):
    app = create_app(
        "sqlite:///" + str(tmp_path / "state.db"),
        TOKEN,
        search_directory=cache,
        artifact_directory=tmp_path / "artifacts",
        search_execution="inline_test",
    )
    original = moo_search.load_partition
    order = []

    def read(directory, name, *args):
        order.append(name)
        if name == "calibration":
            with app.state.sessions() as s:
                j = s.query(SearchJob).one()
                assert "selected_ordinal" in j.result and j.completed_candidates == 4
        return original(directory, name, *args)

    monkeypatch.setattr(moo_search, "load_partition", read)
    with TestClient(app) as c:
        response = c.post(
            "/api/searches",
            headers=HEADERS,
            json={
                "algorithm": algorithm,
                "candidate_budget": 4,
                "fit_rows": 500,
                "validation_rows": 500,
            },
        )
        assert response.status_code == 202
        data = c.get("/api/searches/" + response.json()["id"], headers=HEADERS).json()
        result = data["job"]["result"]
        assert data["job"]["state"] == "completed", data
        assert result["unique_evaluations"] == 4 and result["budget_filled"]
        assert order == ["train", "tune", "calibration", "evaluation"]
        assert result["selection_pareto_ordinals"]
        winner = next(
            x for x in data["candidates"] if x["ordinal"] == result["selected_ordinal"]
        )
        model = joblib.load(
            app.state.artifacts / winner["evidence"]["artifact_filename"]
        )
        x = original(cache, "evaluation", 500, 45, list(RAW_FIELDS))["x"]
        np.testing.assert_array_equal(scores(model, x), model.predict_proba(x)[:, 1])
        partition = original(cache, "evaluation", 500, 45, list(RAW_FIELDS))
        assert (
            moo_search.metrics(
                partition["y"],
                scores(model, partition["x"]),
                result["calibration_threshold"],
                partition["family"],
            )
            == result["diagnostic"]
        )
        assert len({str(v["configuration"]) for v in data["candidates"]}) == 4
        assert all(not x["evidence"]["deployment_eligible"] for x in data["candidates"])


def test_optimizer_cancellation_escapes_candidate_exception_handler(
    cache, tmp_path, monkeypatch
):
    app = create_app(
        "sqlite:///" + str(tmp_path / "state.db"),
        TOKEN,
        search_directory=cache,
        artifact_directory=tmp_path / "artifacts",
        search_execution="inline_test",
    )
    original = moo_search.checkpoint
    calls = []

    def cancel(S, jid):
        calls.append(jid)
        if len(calls) == 3:
            with S.begin() as s:
                s.get(SearchJob, jid).state = "cancel_requested"
        original(S, jid)

    monkeypatch.setattr(moo_search, "checkpoint", cancel)
    with TestClient(app) as c:
        r = c.post(
            "/api/searches",
            headers=HEADERS,
            json={
                "algorithm": "mopso",
                "candidate_budget": 4,
                "fit_rows": 500,
                "validation_rows": 500,
            },
        )
        job = c.get("/api/searches/" + r.json()["id"], headers=HEADERS).json()["job"]
        assert (
            job["state"] == "cancelled"
            and job["result"]["stop_reason"] == "operator_cancellation"
        )
