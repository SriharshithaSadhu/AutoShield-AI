"""Telemetry contract fixtures are not live collection or IDS performance evidence."""

import datetime, uuid
import pytest
from fastapi.testclient import TestClient
from autoshield.platform.api import create_app
from autoshield.sensor_agent import validate_server
from autoshield.sensors import capability, ConnectionTableSensor

TOKEN = "sensor-operator-fixture-secret"
AUTH = {"Authorization": "Bearer " + TOKEN}


def health():
    return dict(
        collecting=True,
        polls=1,
        observed_events=1,
        current_sockets=1,
        collection_errors=0,
        state_evictions=0,
        rss_bytes=1000000,
        process_cpu_s=0.1,
    )


def event():
    return dict(
        event_id=str(uuid.uuid4()),
        observed_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        local_address="127.0.0.1",
        remote_address="127.0.0.1",
        local_port=50000,
        remote_port=8000,
        transport="tcp",
        connection_state="ESTABLISHED",
    )


def test_sensor_auth_dedup_limits_disable_and_restart(tmp_path):
    url = "sqlite:///" + str(tmp_path / "state.db")
    with TestClient(create_app(url, TOKEN)) as c:
        assert c.get("/api/sensors").status_code == 401
        body = {"name": "Engineering fixture sensor", "authorized_interface": True}
        enrollment = c.post("/api/sensors", headers=AUTH, json=body).json()
        sid = enrollment["id"]
        versions = c.get("/api/registry", headers=AUTH).json()["versions"]
        for version in versions:
            verdict = c.get(
                f"/api/sensors/{sid}/compatibility/" + version["id"], headers=AUTH
            ).json()
            assert verdict["missing_fields"] and not verdict["inference_permitted"]
        sensor_auth = {"X-Sensor-Token": enrollment["sensor_token"]}
        batch = {"health": health(), "events": [event()]}
        assert (
            c.post(
                f"/api/sensors/{sid}/telemetry", headers=AUTH, json=batch
            ).status_code
            == 401
        )
        r = c.post(f"/api/sensors/{sid}/telemetry", headers=sensor_auth, json=batch)
        assert (
            r.status_code == 200
            and r.json()["accepted"] == 1
            and r.json()["detection_performed"]
            and not r.json()["ml_inference_performed"]
        )
        assert (
            c.post(
                f"/api/sensors/{sid}/telemetry", headers=sensor_auth, json=batch
            ).json()["duplicates"]
            == 1
        )
        invalid = {**batch, "events": [{**event(), "local_address": "192.0.2.1"}]}
        assert (
            c.post(
                f"/api/sensors/{sid}/telemetry", headers=sensor_auth, json=invalid
            ).status_code
            == 422
        )
        mixed = {
            **batch,
            "events": [event(), {**event(), "local_address": "192.0.2.1"}],
        }
        assert (
            c.post(
                f"/api/sensors/{sid}/telemetry", headers=sensor_auth, json=mixed
            ).status_code
            == 422
        )
        assert len(c.get("/api/live-observations", headers=AUTH).json()) == 1
        assert (
            c.post(
                f"/api/sensors/{sid}/telemetry",
                headers=sensor_auth,
                content=b"x" * 131073,
            ).status_code
            == 413
        )
        invalid = {**batch, "events": [{**event(), "Label": 1}]}
        assert (
            c.post(
                f"/api/sensors/{sid}/telemetry", headers=sensor_auth, json=invalid
            ).status_code
            == 422
        )
        assert (
            c.post(
                f"/api/sensors/{sid}/telemetry",
                headers=sensor_auth,
                json={**batch, "events": [event() for _ in range(65)]},
            ).status_code
            == 422
        )
        rows = c.get("/api/sensors", headers=AUTH).json()
        assert (
            rows[0]["online"]
            and "token_sha256" not in rows[0]
            and "sensor_token" not in rows[0]
        )
        assert all(
            not x["verified_feature_equivalence"]
            for x in rows[0]["contract"]["model_compatibility"].values()
        )
        assert c.get("/api/overview", headers=AUTH).json()["flows"] == 0
    with TestClient(create_app(url, TOKEN)) as c:
        assert len(c.get("/api/live-observations", headers=AUTH).json()) == 1
        assert c.post(f"/api/sensors/{sid}/disable", headers=AUTH).status_code == 200
        assert (
            c.post(
                f"/api/sensors/{sid}/telemetry", headers=sensor_auth, json=batch
            ).status_code
            == 401
        )


def test_agent_transport_and_feature_boundaries():
    assert validate_server("http://127.0.0.1:8000")
    with pytest.raises(ValueError):
        validate_server("http://192.0.2.1:8000")
    with pytest.raises(ValueError):
        validate_server("https://user:secret@example.org")
    assert (
        not capability()["packet_counters"]
        and capability()["sensor_mode"] == "telemetry_only"
    )
    with pytest.raises(RuntimeError):
        ConnectionTableSensor().poll()
    from autoshield.platform.compatibility import assess_sensor_model
    from autoshield.platform.evidence_sources import schema_for

    schema = schema_for("cse_core6")
    assert assess_sensor_model(capability(), schema)["status"] == "unsupported_features"
    guessed = {"fields": schema.fields, "observation_unit": "socket_state_change"}
    assert (
        assess_sensor_model(guessed, schema)["status"]
        == "incompatible_exporter_semantics"
    )
    structural = {
        "fields": schema.fields,
        "observation_unit": "completed_flow_summary",
        "units": schema.units,
        "feature_definition_profile": schema.name,
    }
    verdict = assess_sensor_model(structural, schema)
    assert (
        verdict["status"] == "compatible_schema" and not verdict["inference_permitted"]
    )


def test_offline_agent_buffer_is_bounded_and_stops(monkeypatch):
    import urllib.error
    from autoshield import sensor_agent

    class FixtureCollector:
        def __init__(self, *a):
            self.running = False

        def start(self):
            self.running = True

        def stop(self):
            self.running = False

        def poll(self):
            return [event() for _ in range(10)]

        def health(self):
            return {**health(), "collecting": self.running, "mode": "telemetry_only"}

    monkeypatch.setattr(sensor_agent, "ConnectionTableSensor", FixtureCollector)

    def offline(*a, **kw):
        raise urllib.error.URLError("Engineering offline fixture")

    monkeypatch.setattr(sensor_agent.urllib.request, "urlopen", offline)
    result = sensor_agent.run_agent(
        "http://127.0.0.1:8000",
        str(uuid.uuid4()),
        "x" * 40,
        seconds=1,
        poll_interval=0.1,
        queue_cap=2,
    )
    assert result["queue_dropped"] > 0 and result["delivery_errors"] > 0
    assert result["remaining_events"] <= 66 and not result["collecting"]


def test_server_retention_bounds_persisted_telemetry(tmp_path, monkeypatch):
    from autoshield.platform import sensor_api

    monkeypatch.setattr(sensor_api, "EVENT_RETENTION", 2)
    with TestClient(
        create_app("sqlite:///" + str(tmp_path / "bounded.db"), TOKEN)
    ) as c:
        enrolled = c.post(
            "/api/sensors",
            headers=AUTH,
            json={
                "name": "Engineering retention fixture",
                "authorized_interface": True,
            },
        ).json()
        body = {"health": health(), "events": [event() for _ in range(3)]}
        response = c.post(
            f"/api/sensors/{enrolled['id']}/telemetry",
            headers={"X-Sensor-Token": enrolled["sensor_token"]},
            json=body,
        )
        assert (
            response.json()["accepted"] == 3
            and response.json()["retention_pruned"] == 1
        )
        assert len(c.get("/api/live-observations", headers=AUTH).json()) == 2


def test_agent_bundle_build_is_repeatable_and_cli_loads_without_models(tmp_path):
    from tools.build_sensor_agent import build
    import subprocess, sys, zipfile

    a = build(tmp_path / "one.pyz")
    b = build(tmp_path / "two.pyz")
    assert a["sha256"] == b["sha256"]
    with zipfile.ZipFile(tmp_path / "one.pyz") as archive:
        assert "autoshield/runtime.py" not in archive.namelist()
        assert "autoshield/network/readiness.py" in archive.namelist()
    # --help never enters live startup. Explicit isolated zip import catches
    # a missing lazily imported readiness module without capturing traffic.
    subprocess.run(
        [sys.executable, "-I", "-c",
         "import sys;sys.path.insert(0,sys.argv[1]);import autoshield.packet_agent;import autoshield.network.readiness as r;assert r.__file__.startswith(sys.argv[1]);assert not any(x in sys.modules for x in ('numpy','sklearn','lightgbm'))",
         str(tmp_path / "one.pyz")],
        capture_output=True, check=True, timeout=10,
    )
    subprocess.run(
        [sys.executable, str(tmp_path / "one.pyz"), "--help"],
        capture_output=True,
        check=True,
        timeout=10,
    )
    subprocess.run(
        [sys.executable, str(tmp_path / "one.pyz"), "packet", "--help"],
        capture_output=True, check=True, timeout=10,
    )
