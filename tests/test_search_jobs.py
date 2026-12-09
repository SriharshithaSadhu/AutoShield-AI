"""Job lifecycle/isolation fixtures test software, not IDS detection accuracy."""

import json
import numpy as np
import pytest
from fastapi.testclient import TestClient
from autoshield.runtime import RAW_FIELDS
from autoshield.platform.api import create_app
from autoshield.platform.store import SearchJob
from autoshield.platform import search

TOKEN = "search-test-only-operator-key"
HEADERS = {"Authorization": "Bearer " + TOKEN}


@pytest.fixture
def cache(tmp_path):
    d = tmp_path / "cache"
    d.mkdir()
    bounds = [0, 13760005, 16060007, 18360007, 27520260]
    (d / "manifest.json").write_text(
        json.dumps({"features": list(RAW_FIELDS), "boundaries": bounds})
    )
    for part, offset in zip(["train", "tune", "calibration", "evaluation"], bounds):
        n = 800
        y = np.arange(n) % 2 if part != "calibration" else np.zeros(n, int)
        x = np.zeros((n, len(RAW_FIELDS)), np.float32)
        for k, v in {
            "PROTOCOL": 6,
            "FLOW_DURATION_MILLISECONDS": 1,
            "IN_PKTS": 1,
            "IN_BYTES": 60,
            "SHORTEST_FLOW_PKT": 60,
            "LONGEST_FLOW_PKT": 60,
            "TCP_FLAGS": 2,
        }.items():
            x[:, RAW_FIELDS.index(k)] = v
        x[:, RAW_FIELDS.index("IN_BYTES")] += np.arange(n) % 100
        np.savez_compressed(
            d / (part + ".npz"),
            x=x,
            y=y,
            row=offset + np.arange(n),
            family=np.where(y == 1, "fixture_attack", "Benign"),
        )
    return d


@pytest.fixture
def app(tmp_path, cache):
    return create_app(
        "sqlite:///" + str(tmp_path / "jobs.db"),
        TOKEN,
        search_directory=cache,
        artifact_directory=tmp_path / "artifacts",
        search_execution="inline_test",
    )


def test_selection_locked_before_calibration(app, monkeypatch, cache):
    original = search.load_partition
    order = []

    def inspect(directory, name, *args):
        order.append(name)
        if name == "calibration":
            with app.state.sessions() as s:
                from sqlalchemy import select

                job = s.scalar(select(SearchJob))
                assert (
                    "selected_ordinal" in job.result and job.completed_candidates == 2
                )
        return original(directory, name, *args)

    monkeypatch.setattr(search, "load_partition", inspect)
    with TestClient(app) as c:
        r = c.post(
            "/api/searches",
            headers=HEADERS,
            json={"fit_rows": 500, "validation_rows": 500},
        )
        assert r.status_code == 202
        d = c.get("/api/searches/" + r.json()["id"], headers=HEADERS).json()
        j = d["job"]
        assert j["state"] == "completed" and len(d["candidates"]) == 2
        assert order == ["train", "tune", "calibration", "evaluation"]
        result = j["result"]
        assert result["deployment_state"] == "NO QUALIFIED CANDIDATE" and result[
            "statistical_guarantee"
        ].startswith("NOT CERTIFIED")
        spans = list(result["partition_row_ranges"].values())
        assert all(a[1] < b[0] for a, b in zip(spans, spans[1:]))
        assert (
            result["diagnostic"]["family_recall"]
            and result["selection_pareto_ordinals"]
        )
        import hashlib, joblib
        from autoshield.scoring import scores

        winner = next(
            x for x in d["candidates"] if x["ordinal"] == result["selected_ordinal"]
        )
        artifact = app.state.artifacts / winner["evidence"]["artifact_filename"]
        assert (
            hashlib.sha256(artifact.read_bytes()).hexdigest()
            == winner["evidence"]["artifact_sha256"]
        )
        diagnostic = original(cache, "evaluation", 500, 45, list(RAW_FIELDS))
        reproduced = search.metrics(
            diagnostic["y"],
            scores(joblib.load(artifact), diagnostic["x"]),
            result["calibration_threshold"],
            diagnostic["family"],
        )
        assert reproduced == result["diagnostic"]
        assert (
            c.post("/api/searches/" + j["id"] + "/cancel", headers=HEADERS).status_code
            == 409
        )


def test_queued_cancellation_prevents_loading(app, monkeypatch, cache):
    def fail(*a):
        raise AssertionError("Cancelled job accessed data")

    monkeypatch.setattr(search, "load_partition", fail)
    with TestClient(app) as c:
        with app.state.sessions.begin() as s:
            s.add(SearchJob(id="queued-after-startup", request={"candidate_budget": 2}))
        assert (
            c.post(
                "/api/searches/queued-after-startup/cancel", headers=HEADERS
            ).status_code
            == 202
        )
        search.run_search("queued-after-startup", app.state.sessions, cache)
        assert (
            c.get("/api/searches/queued-after-startup", headers=HEADERS).json()["job"][
                "state"
            ]
            == "cancelled"
        )


def test_restart_interrupts_unfinished_searches(tmp_path, cache):
    url = "sqlite:///" + str(tmp_path / "restart.db")
    a = create_app(url, TOKEN, search_directory=cache)
    with TestClient(a):
        with a.state.sessions.begin() as s:
            s.add(SearchJob(id="unfinished", state="running", request={}))
    with TestClient(create_app(url, TOKEN, search_directory=cache)) as c:
        assert (
            c.get("/api/searches/unfinished", headers=HEADERS).json()["job"]["state"]
            == "interrupted"
        )


def test_running_cancellation_stops_before_calibration(app, monkeypatch):
    original = search.checkpoint
    calls = []

    def cancel_after_fit(S, jid):
        calls.append(jid)
        if len(calls) == 2:
            with S.begin() as s:
                s.get(SearchJob, jid).state = "cancel_requested"
        original(S, jid)

    monkeypatch.setattr(search, "checkpoint", cancel_after_fit)
    with TestClient(app) as c:
        r = c.post(
            "/api/searches",
            headers=HEADERS,
            json={"fit_rows": 500, "validation_rows": 500},
        )
        d = c.get("/api/searches/" + r.json()["id"], headers=HEADERS).json()
        assert (
            d["job"]["state"] == "cancelled" and d["job"]["completed_candidates"] == 0
        )
        assert not d["candidates"] and not d["job"]["result"]


def test_bad_cache_and_budget_validation(app, cache):
    with TestClient(app) as c:
        for body in [
            {"candidate_budget": 3},
            {"fit_rows": 10001},
            {"directory": "secret"},
        ]:
            assert (
                c.post("/api/searches", headers=HEADERS, json=body).status_code == 422
            )
        assert c.get("/api/searches").status_code == 401
        assert c.get("/api/searches/absent", headers=HEADERS).status_code == 404
        m = json.loads((cache / "manifest.json").read_text())
        m["boundaries"] = [0, 1]
        (cache / "manifest.json").write_text(json.dumps(m))
        r = c.post(
            "/api/searches",
            headers=HEADERS,
            json={"fit_rows": 500, "validation_rows": 500},
        )
        assert r.status_code == 202
        d = c.get("/api/searches/" + r.json()["id"], headers=HEADERS).json()
        assert d["job"]["state"] == "failed" and not d["candidates"]
