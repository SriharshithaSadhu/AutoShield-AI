"""Packet/security pipeline fixtures; no live capture or malicious-traffic claim."""

import json, uuid
import pytest
from fastapi.testclient import TestClient
from packet_reference import write_pcap, ethernet_ipv4
from autoshield.network.packets import read_pcap, decode_packet
from autoshield.network.normalize import wrap_packet, wrap_flow
from autoshield.network.flows import FlowEngine
from autoshield.network.signatures import parse_eve_alert
from autoshield.platform.api import create_app

TOKEN = "network-test-only-operator-key"
AUTH = {"Authorization": "Bearer " + TOKEN}


def health():
    return dict(
        collecting=False,
        observed_events=0,
        queue_dropped=0,
        delivery_errors=0,
        queue_depth=0,
        collection_errors=0,
        rss_bytes=1,
        process_cpu_s=0,
    )


def enroll(c, provider="native_pcap_v1"):
    r = c.post(
        "/api/network-sensors",
        headers=AUTH,
        json={
            "name": "Documented/reference fixture source",
            "interface": "fixture0",
            "provider": provider,
            "mode": "reference_fixture",
            "authorized_source": True,
        },
    )
    assert r.status_code == 201, r.text
    return r.json()


def send(c, source, events):
    return c.post(
        "/api/sensors/" + source["id"] + "/network-events",
        headers={"X-Sensor-Token": source["sensor_token"]},
        json={"health": health(), "events": events},
    )


def test_reference_pcap_end_to_end_preserves_modes_and_assets(tmp_path):
    file = tmp_path / "ref.pcap"
    write_pcap(file)
    engine = FlowEngine()
    events = []
    for p in read_pcap(file, "reference"):
        events.append(wrap_packet(p, "fixture0", "reference", "reference_fixture"))
        events.extend(
            wrap_flow(f, "fixture0", "reference", "reference_fixture")
            for f in engine.observe(p)
        )
    events.extend(
        wrap_flow(f, "fixture0", "reference", "reference_fixture")
        for f in engine.finish()
    )
    with TestClient(create_app("sqlite:///" + str(tmp_path / "state.db"), TOKEN)) as c:
        source = enroll(c)
        response = send(c, source, events)
        assert response.status_code == 200, response.text
        assert (
            response.json()["accepted"] == 12
            and not response.json()["ml_inference_performed"]
        )
        assert send(c, source, events).json()["duplicates"] == 12
        summary = c.get(
            "/api/network/summary?mode=reference_fixture", headers=AUTH
        ).json()
        assert summary["retained_observation_counts"] == {
            "packet_metadata": 10,
            "active_flow": 2,
        }
        assert (
            c.get("/api/network/summary", headers=AUTH).json()[
                "retained_observation_counts"
            ]
            == {}
        )
        assets = c.get(
            "/api/network/assets?mode=reference_fixture", headers=AUTH
        ).json()
        assert len(assets["assets"]) == 4
        assert all(
            "not verified" in x["evidence"]["identity_status"] for x in assets["assets"]
        )
        bad = {
            **events[0],
            "provenance": {**events[0]["provenance"], "mode": "live"},
            "observation_id": str(uuid.uuid4()),
        }
        assert send(c, source, [bad]).status_code == 422
        assert (
            c.get("/api/network/detections?mode=reference_fixture", headers=AUTH).json()
            == []
        )


def test_behavior_fanout_benign_control_dedup_and_investigation(tmp_path):
    def event(index, peer):
        raw = ethernet_ipv4(src="192.0.2.5", dst=peer, sport=40000 + index)
        p = decode_packet(
            raw, 1_000_000_000 + index * 10_000_000, len(raw), 1, str(uuid.uuid4())
        )
        return wrap_packet(p, "fixture0", "constructed-control", "reference_fixture")

    with TestClient(create_app("sqlite:///" + str(tmp_path / "state.db"), TOKEN)) as c:
        source = enroll(c)
        controls = [event(i, "198.51.100.1") for i in range(30)]
        assert send(c, source, controls).status_code == 200
        assert not c.get(
            "/api/network/detections?mode=reference_fixture", headers=AUTH
        ).json()
        varied = [event(100 + i, f"198.51.100.{i+1}") for i in range(21)]
        response = send(c, source, varied)
        assert response.status_code == 200, response.text
        detections = c.get(
            "/api/network/detections?mode=reference_fixture", headers=AUTH
        ).json()
        assert len(detections) == 1
        assert (
            detections[0]["evidence"]["verification_status"] == "unverified"
            and detections[0]["evidence"]["qualification"] == "experimental_heuristic"
        )
        incidents = c.get(
            "/api/network/incidents?mode=reference_fixture", headers=AUTH
        ).json()
        assert len(incidents) == 1
        assert incidents[0]["last_ns"] == detections[0]["last_ns"]
        detail = c.get(
            "/api/network/incidents/" + incidents[0]["id"], headers=AUTH
        ).json()
        assert len(detail["supporting_observations"]) >= 20
        assert send(c, source, varied).json()["duplicates"] == 21
        review = c.post(
            "/api/network/incidents/" + incidents[0]["id"] + "/review",
            headers=AUTH,
            json={
                "reviewer": "Engineering fixture operator",
                "disposition": "benign_observation",
                "evidence": "Constructed positive-control fixture; no live attack was generated.",
            },
        )
        assert (
            review.status_code == 200
            and "not an automatic" in review.json()["review"]["status"]
        )


def test_documented_eve_schema_uses_allowlist_not_ground_truth(tmp_path):
    # Field shape follows official EVE documentation; values are our own
    # schema fixture. No installed/live Suricata execution is implied.
    raw = {
        "timestamp": "2026-01-01T00:00:00.123456+0000",
        "event_type": "alert",
        "src_ip": "192.0.2.1",
        "dest_ip": "198.51.100.1",
        "src_port": 1234,
        "dest_port": 80,
        "proto": "TCP",
        "flow_id": 123,
        "payload": "DO NOT FORWARD",
        "http": {"url": "DO NOT FORWARD"},
        "alert": {
            "signature_id": 1000001,
            "gid": 1,
            "rev": 1,
            "signature": "DOCUMENTED SCHEMA TEST",
            "category": "Fixture category",
            "severity": 2,
            "action": "allowed",
        },
    }
    event = parse_eve_alert(
        json.dumps(raw), "fixture0", "documented-schema", "reference_fixture"
    )
    assert "DO NOT FORWARD" not in json.dumps(event)
    with TestClient(create_app("sqlite:///" + str(tmp_path / "state.db"), TOKEN)) as c:
        source = enroll(c, "suricata_eve_v1")
        response = send(c, source, [event])
        assert response.status_code == 200, response.text
        finding = c.get(
            "/api/network/detections?mode=reference_fixture", headers=AUTH
        ).json()[0]
        assert (
            finding["evidence"]["ground_truth_label"] is None
            and finding["evidence"]["signature"]["signature_id"] == 1000001
        )
        malformed = {
            **event,
            "observation_id": str(uuid.uuid4()),
            "data": {**event["data"], "payload": "forbidden"},
        }
        assert send(c, source, [malformed]).status_code == 422
