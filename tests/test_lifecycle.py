"""Engineering fixtures test approval mechanics, never detection performance."""

import hashlib
import pytest
from pydantic import ValidationError
from autoshield.platform.evidence import (
    CandidateEvidence,
    Evaluation,
    Resource,
    PROFILES,
    qualify,
)
from autoshield.platform.evidence_sources import schema_for, bundled
from autoshield.platform.lifecycle import Registry, LifecycleError, Conflict
from autoshield.platform.store import connect, RegistryVersion

ENV = "engineering-fixture-environment"
PROFILE = "desktop_historical_replay"


def fixture_evidence(blob=b"fixture-a"):
    sha = hashlib.sha256(blob).hexdigest()
    return CandidateEvidence(
        version_id="fixture@" + sha[:16],
        model_id="engineering_fixture",
        artifact_sha256=sha,
        artifact_integrity="verified",
        feature_schema=schema_for("cse_core6"),
        schema_verified=True,
        training={"scope": "engineering fixture only"},
        selection={"scope": "fixture"},
        calibration={"threshold": 0.5, "scope": "fixture"},
        evaluation=Evaluation(
            dataset="engineering fixture",
            partition="fixture",
            benign=10000,
            attacks=100,
            fp=1,
            tp=80,
        ),
        resources=[
            Resource(
                metric=m,
                value=v,
                environment=ENV,
                definition="Engineering fixture",
                source="test fixture",
            )
            for m, v in [
                ("model_bytes", len(blob)),
                ("single_flow_service_p95_ms", 1),
                ("process_peak_rss_bytes", 1000000),
            ]
        ],
        application_validation={
            "rows": 10100,
            "maximum_score_error": 0,
            "decisions_match": True,
            "model_sha256": sha,
            "threshold": 0.5,
            "schema_sha256": schema_for("cse_core6").fingerprint(),
        },
        deployment_environment=ENV,
    )


@pytest.fixture
def registry(tmp_path):
    engine, sessions = connect("sqlite:///" + str(tmp_path / "state.db"))
    r = Registry(
        sessions, tmp_path / "archive", loader=lambda blob, e: blob, environment=ENV
    )
    yield r
    engine.dispose()


def test_evidence_states_and_environment():
    e = fixture_evidence()
    assert qualify(e, PROFILES[PROFILE], ENV)["eligible"]
    mismatched = e.model_copy(deep=True)
    mismatched.application_validation["threshold"] = 0.7
    assert not qualify(mismatched, PROFILES[PROFILE], ENV)["eligible"]
    assert qualify(e, PROFILES["desktop_live"], ENV)["state"] == "insufficient_evidence"
    assert not qualify(e, PROFILES[PROFILE], "other-hardware")["eligible"]
    assert (
        qualify(e.model_copy(update={"evaluation": None}), PROFILES[PROFILE], ENV)[
            "state"
        ]
        == "evaluation_pending"
    )
    bad = e.model_copy(update={"evaluation": e.evaluation.model_copy(update={"tp": 1})})
    assert qualify(bad, PROFILES[PROFILE], ENV)["state"] == "unqualified"
    with pytest.raises(ValidationError):
        Evaluation(
            dataset="fixture", partition="fixture", benign=1, attacks=1, fp=2, tp=0
        )
    with pytest.raises(ValidationError):
        Resource(
            metric="model_bytes",
            value=float("nan"),
            environment=ENV,
            definition="fixture",
            source="fixture",
        )


def test_explicit_approval_cas_rollback_and_restart(registry):
    r = registry
    first = fixture_evidence()
    second = fixture_evidence(b"fixture-b")
    r.register(first, b"fixture-a")
    r.register(second, b"fixture-b")
    with pytest.raises(LifecycleError):
        r.switch(PROFILE, first.version_id, 0, False, "Fixture approval reason")
    assert r.active() == []
    r.switch(PROFILE, first.version_id, 0, True, "Approve engineering fixture A")
    pinned = r.snapshot(PROFILE)
    with pytest.raises(Conflict):
        r.switch(PROFILE, second.version_id, 0, True, "Stale fixture approval")
    r.switch(PROFILE, second.version_id, 1, True, "Approve engineering fixture B")
    assert pinned.estimator == b"fixture-a"
    assert r.snapshot(PROFILE).estimator == b"fixture-b"
    restarted = Registry(r.S, r.directory, loader=r.loader, environment=ENV)
    assert restarted.snapshot(PROFILE).version_id == second.version_id
    restarted.switch(
        PROFILE, None, 2, True, "Rollback engineering fixture", rollback=True
    )
    assert restarted.snapshot(PROFILE).version_id == first.version_id
    assert len(restarted.history()) == 3


def test_tampering_never_changes_active_pointer(registry):
    r = registry
    e = fixture_evidence()
    other = fixture_evidence(b"fixture-b")
    r.register(e, b"fixture-a")
    r.register(other, b"fixture-b")
    r.switch(PROFILE, e.version_id, 0, True, "Approve engineering fixture")
    (r.directory / (other.artifact_sha256 + ".joblib")).write_bytes(b"corrupted")
    with pytest.raises(LifecycleError):
        r.switch(PROFILE, other.version_id, 1, True, "Reject corrupted fixture")
    assert r.active()[0]["version_id"] == e.version_id
    with r.S.begin() as s:
        v = s.get(RegistryVersion, e.version_id)
        v.evidence = {**v.evidence, "artifact_sha256": other.artifact_sha256}
    with pytest.raises(LifecycleError):
        r.snapshot(PROFILE)


def test_version_cannot_change_schema(registry):
    e = fixture_evidence()
    registry.register(e, b"fixture-a")
    changed = e.model_copy(update={"feature_schema": schema_for("flow14")})
    with pytest.raises(Conflict):
        registry.register(changed, b"fixture-a")
    with pytest.raises(Conflict):
        registry.register(
            e.model_copy(update={"calibration": {"threshold": 0.7}}), b"fixture-a"
        )


def test_real_candidates_cannot_qualify_live():
    for e, blob in bundled():
        assert not qualify(
            e, PROFILES["desktop_live"], e.deployment_environment or ENV
        )["eligible"]
        assert hashlib.sha256(blob).hexdigest() == e.artifact_sha256


def test_api_fixture_approval_activates_only_pinned_replay(tmp_path):
    """Entirely fabricated evidence/model for control-path mechanics, not qualification."""
    import csv
    import numpy as np
    from fastapi.testclient import TestClient
    from autoshield.platform.api import create_app
    from autoshield.platform.replay import REQUIRED

    path = tmp_path / "engineering_fixture.csv"
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=sorted(REQUIRED))
        writer.writeheader()
        row = dict.fromkeys(REQUIRED, 0)
        row.update(
            FLOW_END_MILLISECONDS=1000,
            IPV4_SRC_ADDR="192.0.2.1",
            IPV4_DST_ADDR="192.0.2.2",
            L4_DST_PORT=80,
            PROTOCOL=6,
        )
        writer.writerow(row)
    token = "engineering-fixture-token-only"
    headers = {"Authorization": "Bearer " + token}
    app = create_app(
        "sqlite:///" + str(tmp_path / "api.db"),
        token,
        path,
        artifact_directory=tmp_path / "candidates",
    )

    class FixtureModel:
        @property
        def booster_(self):
            return self

        def predict(self, x, num_threads=1):
            return np.full(len(x), 0.9)

    with TestClient(app) as client:
        r = app.state.registry
        r.environment = ENV
        r.loader = lambda blob, e: FixtureModel()
        e = fixture_evidence().model_copy(
            update={"model_id": "flow", "feature_schema": schema_for("flow14")}
        )
        e.application_validation["schema_sha256"] = e.feature_schema.fingerprint()
        r.register(e, b"fixture-a")
        response = client.post(
            "/api/deployments/" + PROFILE + "/promote",
            headers=headers,
            json={
                "version_id": e.version_id,
                "approved": True,
                "expected_revision": 0,
                "reason": "Engineering fixture approval only",
            },
        )
        assert response.status_code == 200, response.text
        response = client.post(
            "/api/replays", headers=headers, json={"model": "active", "max_rows": 1}
        )
        assert response.status_code == 202, response.text
        run = client.get("/api/overview", headers=headers).json()["runs"][0]
        assert run["state"] == "completed" and run["alerts"] == 1
        assert run["timings"]["version_identity"]["version_id"] == e.version_id
        assert (
            client.get("/api/overview", headers=headers).json()["live_recall"] is None
        )
