"""Native process adapter contracts; synthetic fixtures are engineering tests only."""

import json, hashlib
import pytest
from fastapi.testclient import TestClient
from autoshield.platform.api import create_app
from autoshield.platform.search_contract import SearchRequest
from autoshield.platform.search import Cancelled
from autoshield.platform.store import SearchJob
from test_native_model import dataset

TOKEN = "native-job-contract-test-only"
AUTH = {"Authorization": "Bearer " + TOKEN}


def configure(tmp_path, monkeypatch):
    import autoshield.platform.native_search as ns

    source = tmp_path / "source"
    source.mkdir()
    dataset(source)
    p = source / "protocol.json"
    protocol = json.loads(p.read_text())
    protocol.update(seeds=[43], unique_budget=2, runtime_limit_s=60)
    p.write_text(json.dumps(protocol))
    m = source / "manifest.json"
    manifest = json.loads(m.read_text())
    manifest["protocol_sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
    m.write_text(json.dumps(manifest))
    identity = hashlib.sha256(m.read_bytes()).hexdigest()
    monkeypatch.setattr(ns, "APPROVED_MANIFEST", identity)
    monkeypatch.setenv("AUTOSHIELD_NATIVE_DATA", str(source))
    return ns, identity


def test_native_job_admission_training_registry_and_mode_isolation(
    tmp_path, monkeypatch
):
    ns, identity = configure(tmp_path, monkeypatch)
    app = create_app(
        "sqlite:///" + str(tmp_path / "jobs.db"),
        TOKEN,
        artifact_directory=tmp_path / "artifacts",
        search_execution="inline_test",
    )
    with TestClient(app) as c:
        assert c.get("/api/search-space").status_code == 401
        spec = c.get("/api/search-space", headers=AUTH).json()
        assert spec["native_datasets"][0]["id"] == identity
        body = dict(
            telemetry_profile="autoshield_native16_v1",
            dataset="registered_native",
            native_dataset_id=identity,
            algorithm="fixed_reference_bank",
            candidate_budget=2,
            seed=43,
        )
        invalid = dict(body, native_dataset_id="0" * 64)
        assert c.post("/api/searches", headers=AUTH, json=invalid).status_code == 409
        response = c.post("/api/searches", headers=AUTH, json=body)
        assert response.status_code == 202, response.text
        d = c.get("/api/searches/" + response.json()["id"], headers=AUTH).json()
        assert d["job"]["state"] == "completed", d
        assert len(d["candidates"]) == 2
        assert d["job"]["result"]["representation"] == "autoshield_native16_v1"
        assert d["job"]["result"]["qualification"] == "NO QUALIFIED CANDIDATE"
        assert d["job"]["result"]["selected_ordinal"] in (0, 1)
        assert all(
            v["evidence"]["deployment_eligible"] is False for v in d["candidates"]
        )


def test_native_cancellation_before_first_fit(tmp_path, monkeypatch):
    ns, identity = configure(tmp_path, monkeypatch)
    from autoshield.platform.store import connect

    engine, S = connect("sqlite:///" + str(tmp_path / "cancel.db"))
    import uuid

    jid = str(uuid.uuid4())
    request = SearchRequest(
        telemetry_profile="autoshield_native16_v1",
        dataset="registered_native",
        native_dataset_id=identity,
    ).model_dump()
    with S.begin() as s:
        s.add(SearchJob(id=jid, request=request))

    def cancel(*args):
        raise Cancelled()

    monkeypatch.setattr(ns, "checkpoint", cancel)
    ns.run_native_search(jid, S, None, tmp_path / "artifacts")
    with S() as s:
        j = s.get(SearchJob, jid)
        assert j.state == "cancelled"
        assert j.completed_candidates == 0
    engine.dispose()


def test_cancellation_during_fit_keeps_completed_fit_evidence(tmp_path, monkeypatch):
    ns, identity = configure(tmp_path, monkeypatch)
    from autoshield.platform.store import connect, SearchCandidate
    from sqlalchemy import select
    import uuid
    engine, S = connect("sqlite:///" + str(tmp_path / "midfit.db"))
    jid = str(uuid.uuid4())
    request = SearchRequest(telemetry_profile="autoshield_native16_v1", dataset="registered_native", native_dataset_id=identity).model_dump()
    with S.begin() as session:
        session.add(SearchJob(id=jid, request=request))
    def finished_fit(directory, output, **kwargs):
        with S.begin() as session:
            session.get(SearchJob, jid).state = "cancel_requested"
        kwargs["on_candidate"]("mopso", 42, {"ordinal":0, "config":{"trees":16,"features":8}, "metrics":{"serialized_size_mb":0.001}, "partial_auc":0.5, "fit_s":0.25, "feasibility":{"feasible":False,"normalized_violations":{"recall":0,"fpr":2}}})
        raise AssertionError("Cancellation must stop before calibration")
    monkeypatch.setattr(ns, "experiment", finished_fit)
    ns.run_native_search(jid, S, None, tmp_path / "artifacts")
    with S() as session:
        job = session.get(SearchJob, jid)
        assert job.state == "cancelled" and job.completed_candidates == 1
        evidence = session.scalar(select(SearchCandidate)).evidence
        assert evidence["fit_s"] == 0.25 and evidence["deployment_eligible"] is False
        assert evidence["feasibility"]["violations"] == [{"metric":"fpr","value":2,"limit":0}]
    engine.dispose()
