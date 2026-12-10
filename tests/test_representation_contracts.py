import hashlib, json
from pathlib import Path
import pytest
from pydantic import ValidationError
from fastapi.testclient import TestClient
from autoshield.platform.representations import NativeDatasetDeclaration, readiness
from autoshield.platform.api import create_app
from autoshield.network.native import contract
from test_network_intelligence import TOKEN, AUTH


def declaration():
    profile = contract()
    parts = {}
    for index, name in enumerate(("fit", "selection", "calibration", "evaluation")):
        parts[name] = {
            "source_sha256": "a" * 64,
            "session_id": "declared-fixture-session",
            "start_ns": index * 10000000000,
            "end_ns": index * 10000000000 + 5000000000,
            "unit_ids_sha256": hashlib.sha256(name.encode()).hexdigest(),
            "label_mapping_sha256": "b" * 64,
        }
    return {
        "representation": profile["profile"],
        "schema_sha256": profile["schema_sha256"],
        "extractor_identity": profile["extractor_version"],
        "extraction_configuration_sha256": "c" * 64,
        "feature_ids": profile["feature_ids"],
        "label_evidence_sha256": "d" * 64,
        "frozen_protocol_sha256": "e" * 64,
        **parts,
    }


def test_native_declarations_do_not_imply_verified_labels_or_training():
    raw = declaration()
    parsed = NativeDatasetDeclaration.model_validate(raw)
    assert not readiness(parsed)["training_ready"]
    raw["selection"]["start_ns"] = 1
    with pytest.raises(ValidationError):
        NativeDatasetDeclaration.model_validate(raw)


def test_native_request_never_reaches_historical_nf_adapter(tmp_path):
    app = create_app("sqlite:///" + str(tmp_path / "profiles.db"), TOKEN)
    with TestClient(app) as client:
        raw = declaration()
        r = client.post(
            "/api/network/native-datasets/check-declaration", headers=AUTH, json=raw
        )
        assert r.status_code == 200 and not r.json()["execution_allowed"]
        request = {
            "algorithm": "random",
            "dataset": "registered_native",
            "telemetry_profile": "autoshield_native16_v1",
            "native_dataset_id": "a" * 64,
            "feature_max": 16,
        }
        r = client.post("/api/searches", headers=AUTH, json=request)
        assert r.status_code == 409, r.text
        assert client.get("/api/searches", headers=AUTH).json() == []
        request["dataset"] = "nf_ton_iot_v3_development"
        assert (
            client.post("/api/searches", headers=AUTH, json=request).status_code == 422
        )


def test_native16_contract_remains_frozen():
    baseline = json.loads(
        (
            Path(__file__).resolve().parents[1]
            / "docs/platform/native_flow_profile_v1.json"
        ).read_text()
    )
    assert contract() == baseline
