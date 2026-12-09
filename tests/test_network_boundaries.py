"""Targeted trust-boundary checks beyond happy-path ingestion."""

import uuid
from fastapi.testclient import TestClient
from test_network_intelligence import AUTH, TOKEN, enroll, send
from autoshield.platform.api import create_app
from autoshield.network.normalize import wrap_flow
from autoshield.network.packets import decode_packet
from autoshield.network.flows import FlowEngine
from packet_reference import ethernet_ipv4


def test_flow_envelope_binding_and_compatibility_restriction(tmp_path):
    app = create_app("sqlite:///" + str(tmp_path / "boundaries.db"), TOKEN)
    with TestClient(app) as c:
        source = enroll(c)
        flow = FlowEngine()
        flow.observe(
            decode_packet(ethernet_ipv4(), 1000000000, 54, 1, str(uuid.uuid4()))
        )
        observation = wrap_flow(
            flow.finish()[0], "fixture0", "reference", "reference_fixture"
        )
        observation["event_time_ns"] += 1
        assert send(c, source, [observation]).status_code == 422
        assert (
            c.get("/api/network/summary?mode=reference_fixture", headers=AUTH).json()[
                "retained_observation_counts"
            ]
            == {}
        )
        assert c.get("/api/network/feature-compatibility").status_code == 401
        contract = c.get("/api/network/feature-compatibility", headers=AUTH).json()
        assert not contract["historical_ml_inference_permitted"]
        assert contract["verified_compatible_historical_profiles"] == []
        # Network credentials cannot inject host-socket observations through
        # the older route, even with a valid token for their own enrollment.
        from test_sensors import health

        r = c.post(
            "/api/sensors/" + source["id"] + "/telemetry",
            headers={"X-Sensor-Token": source["sensor_token"]},
            json={"health": health(), "events": []},
        )
        assert r.status_code == 401
