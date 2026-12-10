import uuid
import pytest
from fastapi.testclient import TestClient
from packet_reference import ethernet_ipv4
from autoshield.network.packets import decode_packet
from autoshield.network.flows import FlowEngine
from autoshield.network.windows import WindowEngine, wrap_window, transform
from autoshield.platform.api import create_app
from test_network_intelligence import TOKEN, AUTH, enroll, send


def packet(t, port=1000, destination="192.0.2.2", flags=2):
    data = ethernet_ipv4(dport=port, dst=destination, flags=flags)
    return decode_packet(data, int(t * 1e9), len(data), 1, str(uuid.uuid4()))


def test_window_closure_is_causal_and_late_data_cannot_rewrite_it():
    engine = WindowEngine("causal", observation_start_ns=0)
    assert engine.observe(packet(1.1)) == []
    assert engine.observe(packet(2.1)) == []
    first = engine.advance(4000000000)[0]
    assert first["packet_count"] == 1 and not first["partial"]
    assert len(transform(first)) == 12
    assert engine.observe(packet(1.2)) == []
    assert engine.counters["late_packets"] == 1 and first["packet_count"] == 1
    assert all(row["partial"] for row in engine.finish())
    assert engine.finish() == []
    with pytest.raises(RuntimeError):
        engine.observe(packet(2.2))


def test_bounded_diversity_and_capacity_do_not_recreate_evicted_window():
    engine = WindowEngine(
        "bounded", max_windows=1, lateness_s=10, diversity_cap=2, observation_start_ns=0
    )
    for i in range(3):
        engine.observe(packet(1.1 + i * 0.01, destination="192.0.2." + str(i + 2)))
    row = engine.observe(packet(2.1))[0]
    assert row["partial"] and row["termination"] == "capacity_eviction"
    assert (
        row["distinct_destinations_lower_bound"] == 2
        and row["diversity_overflow_observations"] == 1
    )
    engine.observe(packet(1.2))
    assert engine.counters["capacity_rejected_packets"] == 1
    assert len(engine.buckets) == 1
    with pytest.raises(ValueError):
        transform(row)


def test_windows_keep_packets_when_flow_state_is_exhausted():
    flow = FlowEngine(max_flows=4)
    windows = WindowEngine("pressure", observation_start_ns=0)
    for i in range(100):
        p = packet(1.01 + i * 0.001, port=1000 + i)
        before = len(flow.flows)
        old = flow.counters["capacity_evictions"]
        exports = flow.observe(p)
        windows.observe(
            p,
            len(flow.flows) - before + len(exports),
            flow.counters["capacity_evictions"] - old,
        )
    row = windows.advance(4000000000)[0]
    assert row["packet_count"] == 100 and row["flow_evictions"] == 96
    assert (
        flow.counters["capacity_evictions"] == 96
        and windows.counters["peak_open_windows"] == 1
    )
    assert len(transform(row)) == 12


def test_window_api_routes_heuristics_and_operational_pressure_separately(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("AUTOSHIELD_WINDOW_ATTEMPT_THRESHOLD", "3")
    app = create_app("sqlite:///" + str(tmp_path / "window.db"), TOKEN)
    with TestClient(app) as client:
        source = enroll(client)
        engine = WindowEngine("window-http", observation_start_ns=0)
        for i in range(3):
            engine.observe(packet(1.1 + i * 0.01), 1, int(i > 0))
        row = engine.advance(4000000000)[0]
        event = wrap_window(row, "fixture0", "window-http", "reference_fixture")
        response = send(client, source, [event])
        assert response.status_code == 200, response.text
        detections = client.get(
            "/api/network/detections?mode=reference_fixture", headers=AUTH
        ).json()
        assert {d["category"] for d in detections} == {
            "observed_connection_attempt_burst",
            "operational_flow_state_pressure",
        }
        assert all(d["evidence"]["ground_truth_label"] is None for d in detections)
        assert send(client, source, [event]).json()["duplicates"] == 1
        assert (
            len(
                client.get(
                    "/api/network/detections?mode=reference_fixture", headers=AUTH
                ).json()
            )
            == 2
        )
        assert (
            client.get("/api/network/summary", headers=AUTH).json()[
                "retained_observation_counts"
            ]
            == {}
        )
        event["observation_id"] = str(uuid.uuid4())
        event["data"]["ack_packets"] = 99
        assert send(client, source, [event]).status_code == 422


def test_resolution_priority_reserves_window_capacity_at_equal_total_budget():
    import queue
    from autoshield.packet_agent import TelemetryBuffer

    fifo = TelemetryBuffer("fifo")
    priority = TelemetryBuffer("resolution_priority")
    assert (
        sum(q.maxsize for q in fifo.queues)
        == sum(q.maxsize for q in priority.queues)
        == 320
    )
    for _ in range(320):
        fifo.put_nowait(({"telemetry_type": "packet_metadata"}, 0))
    for _ in range(256):
        priority.put_nowait(({"telemetry_type": "packet_metadata"}, 0))
    window = ({"telemetry_type": "window_summary"}, 0)
    with pytest.raises(queue.Full):
        fifo.put_nowait(window)
    priority.put_nowait(window)
    assert priority.get_nowait() == window


def test_authenticated_refresh_hint_preserves_window_mode(tmp_path):
    app = create_app("sqlite:///" + str(tmp_path / "hint.db"), TOKEN)
    with TestClient(app) as client:
        source = enroll(client)
        with client.websocket_connect("/api/events") as ws:
            ws.send_json({"token": TOKEN})
            assert ws.receive_json()["type"] == "overview"
            assert ws.receive_json()["type"] == "network_changed"
            engine = WindowEngine("hint", observation_start_ns=0)
            engine.observe(packet(1.1))
            event = wrap_window(
                engine.advance(4000000000)[0], "fixture0", "hint", "reference_fixture"
            )
            assert send(client, source, [event]).status_code == 200
            assert ws.receive_json()["type"] == "overview"
            hint = ws.receive_json()
            assert hint["type"] == "network_changed"
            assert hint["modes"] == ["reference_fixture"]
            assert hint["server_sent_wall_ns"] > 0
        coverage = client.get(
            "/api/network/coverage?mode=reference_fixture", headers=AUTH
        ).json()
        assert coverage["retained_observations_by_resolution"]["window_summary"] == 1
        assert coverage["actual_ml_inference_attempts"] == 0
