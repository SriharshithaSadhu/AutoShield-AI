"""Application contract tests; engineering fixtures are not accuracy benchmarks."""

import csv, json
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from autoshield.platform.api import create_app
from autoshield.platform.replay import REQUIRED
from autoshield.platform.store import Run

TOKEN = "test-only-operator-secret-12345"
HEADERS = {"Authorization": "Bearer " + TOKEN}


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "flows.csv"
    fields = sorted(REQUIRED | {"Label", "Attack"})
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for i in range(8):
            row = dict.fromkeys(fields, 0)
            row.update(
                FLOW_END_MILLISECONDS=1000 + i,
                IPV4_SRC_ADDR="192.0.2.1",
                IPV4_DST_ADDR="192.0.2.2",
                L4_DST_PORT=80,
                PROTOCOL=6,
                FLOW_DURATION_MILLISECONDS=1,
                IN_PKTS=1,
                IN_BYTES=60,
                SHORTEST_FLOW_PKT=60,
                LONGEST_FLOW_PKT=60,
                TCP_FLAGS=2,
                Label=i % 2,
                Attack="test fixture",
            )
            w.writerow(row)
    return path


@pytest.fixture
def app(tmp_path, source):
    return create_app("sqlite:///" + str(tmp_path / "state.db"), TOKEN, source)


def test_auth_and_unknown_metrics(app):
    with TestClient(app) as c:
        assert c.get("/api/overview").status_code == 401
        assert (
            c.get("/api/models", headers={"Authorization": "Bearer wrong"}).status_code
            == 401
        )
        o = c.get("/api/overview", headers=HEADERS).json()
        assert o["live_fpr"] is None and o["flows"] == 0
        assert o["deployment_state"] == "NO QUALIFIED CANDIDATE"


def test_real_inference_persistence_review_and_rejection(app):
    with TestClient(app) as c:
        r = c.post(
            "/api/replays", headers=HEADERS, json={"model": "flow", "max_rows": 8}
        )
        assert r.status_code == 202
        o = c.get("/api/overview", headers=HEADERS).json()
        assert o["flows"] == 8 and o["runs"][0]["state"] == "completed"
        assert o["runs"][0]["timings"]["batches"] == 1
        flows = c.get("/api/observations", headers=HEADERS).json()
        assert len(flows) == 8 and all(0 <= f["score"] <= 1 for f in flows)
        body = dict(
            observation_id=flows[0]["id"],
            label=0,
            reviewer="fixture operator",
            evidence="Engineering contract test; not an incident claim.",
        )
        assert c.post("/api/feedback", headers=HEADERS, json=body).status_code == 201
        assert c.post("/api/feedback", headers=HEADERS, json=body).status_code == 409
        assert c.post("/api/models/hybrid/promote", headers=HEADERS).status_code == 409
        events = c.get("/api/audit", headers=HEADERS).json()
        assert {
            "replay_started",
            "replay_completed",
            "feedback_recorded",
            "promotion_rejected",
        } <= {e["kind"] for e in events}


def test_request_limits_and_no_arbitrary_files(app):
    with TestClient(app) as c:
        for body in [
            {"model": "flow", "max_rows": 10001},
            {"model": "flow", "max_rows": 0},
            {"model": "uploaded.pkl"},
            {"model": "flow", "path": "C:/private.csv"},
        ]:
            assert c.post("/api/replays", headers=HEADERS, json=body).status_code == 422


def test_missing_source_is_unavailable(tmp_path):
    with TestClient(
        create_app("sqlite:///:memory:", TOKEN, tmp_path / "absent.csv")
    ) as c:
        assert c.post("/api/replays", headers=HEADERS, json={}).status_code == 409


def test_bad_source_fails_honestly(app, source):
    source.write_text("wrong,headers\n1,2\n")
    with TestClient(app) as c:
        assert c.post("/api/replays", headers=HEADERS, json={}).status_code == 202
        o = c.get("/api/overview", headers=HEADERS).json()
        assert o["runs"][0]["state"] == "failed" and o["flows"] == 0


def test_restart_preserves_completed_and_marks_interrupted(tmp_path, source):
    url = "sqlite:///" + str(tmp_path / "persist.db")
    a = create_app(url, TOKEN, source)
    with TestClient(a) as c:
        c.post("/api/replays", headers=HEADERS, json={"max_rows": 8})
        with a.state.sessions.begin() as s:
            s.add(
                Run(id="interrupted-fixture", model="flow", state="running", max_rows=8)
            )
    with TestClient(create_app(url, TOKEN, source)) as c:
        o = c.get("/api/overview", headers=HEADERS).json()
        assert o["flows"] == 8
        assert {r["state"] for r in o["runs"]} == {"completed", "interrupted"}


def test_websocket_requires_authentication(app):
    with TestClient(app) as c:
        with c.websocket_connect("/api/events") as ws:
            ws.send_json({"token": "wrong"})
            with pytest.raises(WebSocketDisconnect):
                ws.receive_json()
        with c.websocket_connect("/api/events") as ws:
            ws.send_json({"token": TOKEN})
            message = ws.receive_json()
            assert (
                message["type"] == "overview" and message["data"]["live_recall"] is None
            )


def test_labels_do_not_reach_inference(app, source):
    with TestClient(app) as c:
        c.post("/api/replays", headers=HEADERS, json={"max_rows": 8})
        first = [f["score"] for f in c.get("/api/observations", headers=HEADERS).json()]
        with source.open(newline="") as f:
            reader = csv.DictReader(f)
            fields = reader.fieldnames
            rows = list(reader)
        for row in rows:
            row["Label"] = str(1 - int(row["Label"]))
            row["Attack"] = "other label"
        with source.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            w.writerows(rows)
        c.post("/api/replays", headers=HEADERS, json={"max_rows": 8})
        second = c.get("/api/observations", headers=HEADERS).json()
        assert [f["score"] for f in second[:8]] == first


def test_registry_uses_saved_measurements(app):
    with TestClient(app) as c:
        m = c.get("/api/models", headers=HEADERS).json()
        assert {x["id"] for x in m} == {"flow", "hybrid", "cse_march1"}
        assert all(
            not x["deployment_eligible"]
            and x["evidence_file"]
            == (
                "docs/platform/cse_profile_reconstruction.json"
                if x["id"] == "cse_march1"
                else "results/metrics.json"
            )
            and x["rejection_reasons"]
            for x in m
        )


def test_registry_contract_approval_and_profile_rejection(app):
    with TestClient(app) as c:
        assert c.get("/api/registry").status_code == 401
        data = c.get("/api/registry", headers=HEADERS).json()
        assert {"flow", "hybrid", "cse_march1"}.issubset(
            {v["model_id"] for v in data["versions"]}
        ) and not data["active"]
        cse = next(v for v in data["versions"] if v["model_id"] == "cse_march1")
        assert cse["assessments"]["desktop_live"]["eligible"] is False
        body = {
            "version_id": cse["id"],
            "reason": "Contract test rejection only",
            "expected_revision": 0,
        }
        assert (
            c.post(
                "/api/deployments/desktop_live/promote", headers=HEADERS, json=body
            ).status_code
            == 422
        )
        assert (
            c.post(
                "/api/deployments/desktop_live/promote",
                headers=HEADERS,
                json={**body, "approved": True},
            ).status_code
            == 409
        )
        assert not c.get("/api/registry", headers=HEADERS).json()["active"]
        assert (
            c.post(
                "/api/replays", headers=HEADERS, json={"model": "active", "max_rows": 1}
            ).status_code
            == 409
        )
