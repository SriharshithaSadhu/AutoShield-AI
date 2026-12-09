import json, uuid
import pytest
from fastapi.testclient import TestClient
from packet_reference import write_pcap, ethernet_ipv4
from autoshield.network.flows import FlowEngine
from autoshield.network.packets import decode_packet, TSHARK_FIELDS, parse_tshark_fields
from autoshield.network.native import contract, transform
from autoshield.platform.api import create_app
from autoshield.platform.store import Sensor, SensorEvent
from tools.prepare_native_flows import prepare
from test_sensors import TOKEN, AUTH


def test_native_features_are_stable_and_identifier_free():
    engine = FlowEngine()
    engine.observe(
        decode_packet(ethernet_ipv4(flags=4), 1000000000, 54, 1, str(uuid.uuid4()))
    )
    # RST exports immediately; use a separate call to retain the output.
    flow = engine.observe(
        decode_packet(ethernet_ipv4(flags=4), 2000000000, 54, 1, str(uuid.uuid4()))
    )[0]
    features = transform(flow)
    assert len(features) == 16 and len(contract()["feature_ids"]) == 16
    flow.update(
        source="203.0.113.123",
        destination="203.0.113.44",
        source_port=12345,
        destination_port=9,
        flow_id=str(uuid.uuid4()),
    )
    flow["first_ns"] += 10**15
    flow["last_ns"] += 10**15
    assert transform(flow) == features
    flow["partial"] = True
    with pytest.raises(ValueError):
        transform(flow)
    flow["partial"] = False
    flow["forward_packets"] = 10**1000
    with pytest.raises(ValueError):
        transform(flow)


def test_unlabeled_preparation_preserves_partial_rows_and_manifest(tmp_path):
    source = tmp_path / "reference.pcap"
    write_pcap(source)
    manifest = prepare(source, tmp_path / "prepared", "development_reference", 100)
    assert manifest["flow_counts"]["flows"] == 2
    assert not manifest["label_mapping"]["training_permitted"]
    records = [
        json.loads(line)
        for line in (tmp_path / "prepared/flows.jsonl").read_text().splitlines()
    ]
    assert all(
        r["label"] is None and r["features"] is None and r["ineligible_reason"]
        for r in records
    )
    assert len(manifest["schema"]["schema_sha256"]) == 64


def test_complete_accounting_is_not_limited_to_dashboard_rows(tmp_path):
    app = create_app("sqlite:///" + str(tmp_path / "accounting.db"), TOKEN)
    with TestClient(app) as client:
        with app.state.sessions.begin() as s:
            s.add(
                Sensor(
                    id="accounting-fixture",
                    name="Unscored bookkeeping fixture",
                    interface="loopback",
                    token_sha256="0" * 64,
                )
            )
            s.flush()
            s.add_all(
                [
                    SensorEvent(
                        sensor_id="accounting-fixture",
                        event_id=str(uuid.uuid4()),
                        observed_at="2026-12-09T00:00:00+00:00",
                        received_at="2026-12-09T00:00:01+00:00",
                        data={},
                    )
                    for _ in range(601)
                ]
            )
        r = client.get(
            "/api/sensors/accounting-fixture/benchmark-accounting?expected_accepted=601",
            headers=AUTH,
        ).json()
        assert (
            r["retained_count"] == 601
            and r["complete_accounting"]
            and r["poll_start_to_receipt_p95_ms"] == 1000
        )
        r = client.get(
            "/api/sensors/accounting-fixture/benchmark-accounting?expected_accepted=602",
            headers=AUTH,
        ).json()
        assert not r["complete_accounting"] and r["missing_or_pruned"] == 1


def test_tshark5_boolean_fields_and_timer_watermarks():
    d = {k: "" for k in TSHARK_FIELDS}
    d.update(
        {
            "frame.number": "1",
            "frame.time_epoch": "1",
            "frame.len": "54",
            "frame.cap_len": "54",
            "ip.src": "192.0.2.1",
            "ip.dst": "192.0.2.2",
            "ip.proto": "6",
            "ip.len": "40",
            "ip.hdr_len": "20",
            "tcp.srcport": "1234",
            "tcp.dstport": "80",
            "tcp.flags": "0x0002",
            "tcp.hdr_len": "20",
            "ip.frag_offset": "0",
            "ip.flags.mf": "False",
        }
    )
    packet = parse_tshark_fields(
        "\t".join(d[k] for k in TSHARK_FIELDS), "boolean-reference"
    )
    assert packet.flow_eligible
    engine = FlowEngine()
    engine.advance(1500000000)
    engine.observe(packet)
    assert engine.counters["out_of_order"] == 0


def test_native_api_uses_shared_transform_on_retained_flow(tmp_path):
    from test_network_intelligence import (
        enroll,
        send,
        TOKEN as NETWORK_TOKEN,
        AUTH as NETWORK_AUTH,
    )
    from autoshield.network.normalize import wrap_flow

    app = create_app("sqlite:///" + str(tmp_path / "native-api.db"), NETWORK_TOKEN)
    with TestClient(app) as client:
        source = enroll(client)
        flow = FlowEngine().observe(
            decode_packet(ethernet_ipv4(flags=4), 1000000000, 54, 1, str(uuid.uuid4()))
        )[0]
        event = wrap_flow(flow, "fixture0", "native-api-reference", "reference_fixture")
        assert send(client, source, [event]).status_code == 200
        r = client.get(
            "/api/network/native-features/"
            + event["observation_id"]
            + "?sensor_id="
            + source["id"],
            headers=NETWORK_AUTH,
        )
        assert r.status_code == 200, r.text
        assert r.json()["features"] == transform(flow)
        assert not r.json()["ml_inference_performed"]
