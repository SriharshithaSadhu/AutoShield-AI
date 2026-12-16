"""Engineering fixtures only; not research accuracy or native qualification."""

import json, hashlib
from pathlib import Path
import numpy as np, pytest, joblib
from sklearn.ensemble import ExtraTreesClassifier
from fastapi.testclient import TestClient
from autoshield.platform.native_model import NativeDataset, NativeModel
from autoshield.platform.api import create_app
from autoshield.network.native import contract
from autoshield.network.flows import FlowEngine
from autoshield.network.packets import decode_packet
from packet_reference import ethernet_ipv4


def dataset(tmp_path):
    protocol = {
        "representation": "autoshield_native16_v1",
        "final_evaluation_independent_network": False,
    }
    (tmp_path / "protocol.json").write_text(json.dumps(protocol))
    manifest = {
        "profile": "autoshield_native16_v1",
        "schema_sha256": contract()["schema_sha256"],
        "protocol_sha256": hashlib.sha256(
            (tmp_path / "protocol.json").read_bytes()
        ).hexdigest(),
        "admitted_for_experimental_training": True,
        "partitions": {},
    }
    for i, role in enumerate(("fit", "selection", "calibration", "evaluation")):
        rows = [
            {
                "id": role + str(j),
                "connection_uid": role + str(j),
                "first_ns": i * 100 + j + 1,
                "last_ns": i * 100 + j + 1,
                "x": [float(j % 2)] * 16,
                "y": j % 2,
                "family": "fixture",
            }
            for j in range(8)
        ]
        p = tmp_path / (role + ".jsonl")
        p.write_text("\n".join(json.dumps(r) for r in rows))
        manifest["partitions"][role] = {
            "file": p.name,
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
        }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    return manifest


def test_native_admission_rejects_changed_and_overlapping_data(tmp_path):
    m = dataset(tmp_path)
    assert NativeDataset(tmp_path).load("fit")[0].shape == (8, 16)
    p = tmp_path / "selection.jsonl"
    rows = [json.loads(l) for l in p.read_text().splitlines()]
    rows[0]["id"] = "fit0"
    p.write_text("\n".join(json.dumps(r) for r in rows))
    with pytest.raises(ValueError):
        NativeDataset(tmp_path)
    m["partitions"]["selection"]["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
    (tmp_path / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(ValueError):
        NativeDataset(tmp_path)


def test_registered_native_offline_inference_never_produces_live_alerts(
    tmp_path, monkeypatch
):
    model = NativeModel(
        ExtraTreesClassifier(n_estimators=2, random_state=1), range(16), 0.6
    )
    model.estimator.fit(np.array([[0.0] * 16, [1.0] * 16]), [0, 1])
    artifact = tmp_path / "fixture.joblib"
    joblib.dump(model, artifact)
    r = {
        "name": "fixture",
        "artifact": artifact.name,
        "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
        "threshold": 0.6,
        "evaluation": {
            "rows": 2,
            "benign": 1,
            "attacks": 1,
            "fp": 0,
            "tp": 1,
            "family_recall": {},
            "worst_supported_10block_fpr": None,
        },
        "reload_scores_identical": True,
    }
    (tmp_path / "results.json").write_text(
        json.dumps(
            {
                "results": [r],
                "dataset_manifest_sha256": "a" * 64,
                "protocol_sha256": "b" * 64,
                "selection_lock_sha256": "c" * 64,
            }
        )
    )
    monkeypatch.setenv("AUTOSHIELD_NATIVE_EXPERIMENT", str(tmp_path))
    token = "native-api-fixture-operator-token"
    auth = {"Authorization": "Bearer " + token}
    engine = FlowEngine()
    raw = ethernet_ipv4(flags=4)
    flow = engine.observe(
        decode_packet(raw, 100, len(raw), 1, "00000000-0000-0000-0000-000000000001")
    )[0]
    with TestClient(create_app("sqlite:///" + str(tmp_path / "state.db"), token)) as c:
        versions = c.get("/api/registry", headers=auth).json()["versions"]
        v = next(v for v in versions if v["model_id"] == "native_fixture")
        response = c.post(
            "/api/native/offline-inference",
            headers=auth,
            json={"version_id": v["id"], "flows": [flow]},
        )
        assert response.status_code == 200, response.text
        assert response.json()["qualified_production_alerts"] == 0
        assert (
            c.get("/api/network/coverage?mode=offline_pcap", headers=auth).json()[
                "actual_ml_inference_attempts"
            ]
            == 1
        )
        assert (
            c.get("/api/network/coverage?mode=live", headers=auth).json()[
                "actual_ml_inference_attempts"
            ]
            == 0
        )
        assert (
            c.post(
                "/api/native/offline-inference",
                headers=auth,
                json={"version_id": v["id"], "mode": "live", "flows": [flow]},
            ).status_code
            == 422
        )
        flow["partial"] = True
        flow["termination"] = "capture_end"
        assert (
            c.post(
                "/api/native/offline-inference",
                headers=auth,
                json={"version_id": v["id"], "flows": [flow]},
            ).status_code
            == 409
        )
        assert v["assessments"]["desktop_live"]["state"] != "qualified_for_profile"
