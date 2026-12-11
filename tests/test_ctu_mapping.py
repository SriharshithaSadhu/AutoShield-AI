from types import SimpleNamespace
import pytest
from tools.audit_ctu_native_session import candidates, key, verified
from autoshield.platform.benchmark_contract import BenchmarkConfiguration
from autoshield.platform.network_intelligence import detector_policy


def test_reverse_tuple_and_unknown_duration_cannot_certify_membership():
    d = dict(
        start=1000,
        end=None,
        possible_end=10000,
        observed=[1, 40, 0, 0],
        first_observed=1000,
        missed_bytes="0",
        orig_pkts="1",
        orig_ip_bytes="40",
        resp_pkts="0",
        resp_ip_bytes="0",
    )
    index = {key(6, "192.0.2.1", 1000, "192.0.2.2", 80): [d]}
    p = SimpleNamespace(
        protocol=6,
        source="192.0.2.2",
        source_port=80,
        destination="192.0.2.1",
        destination_port=1000,
        time_ns=2000,
    )
    assert candidates(p, index) == [d]
    assert not verified(d)
    d["end"] = 2000
    assert verified(d)
    d["observed"][0] = 2
    assert not verified(d)
    index[next(iter(index))].append(dict(d))
    assert len(candidates(p, index)) == 2  # must remain ambiguous even for equal labels


def test_benchmark_identity_cannot_silently_change_window_semantics():
    kwargs = dict(
        hardware_evidence_sha256="a" * 64,
        workload_evidence_sha256="b" * 64,
        flow_state_capacity=32,
        delivery_policy="fifo",
    )
    assert BenchmarkConfiguration(**kwargs).outbound_queue_slots == 320
    with pytest.raises(ValueError):
        BenchmarkConfiguration(**kwargs, window_schema_sha256="c" * 64)
    with pytest.raises(ValueError):
        BenchmarkConfiguration(**kwargs, outbound_queue_slots=10000)
    assert (
        BenchmarkConfiguration(**kwargs).window_schema_sha256
        == "1c83e7e4cc40da097505c1427f02b55ae601a133f40467c87f0e26080d5df919"
    )


def test_packet_metadata_keeps_deepcopy_values_without_mutating_source():
    from dataclasses import asdict
    from packet_reference import ethernet_ipv4
    from autoshield.network.packets import decode_packet

    raw = ethernet_ipv4()
    p = decode_packet(raw, 1, len(raw), 1, "metadata-test")
    result = p.metadata()
    assert result == asdict(p)
    result["source"] = "changed envelope"
    assert p.source != result["source"]


def test_policy_hash_tracks_operator_threshold_without_attack_confirmation(monkeypatch):
    a = detector_policy()
    monkeypatch.setenv("AUTOSHIELD_WINDOW_ATTEMPT_THRESHOLD", "99")
    b = detector_policy()
    assert a["sha256"] != b["sha256"]
    assert "analyst" in b["automatic_grouping"]


def test_untrusted_negative_stage_losses_are_rejected_but_signal_exit_is_valid():
    from autoshield.platform.network_api import NetworkHealth

    base = dict(
        collecting=False,
        observed_events=0,
        queue_dropped=0,
        delivery_errors=0,
        queue_depth=0,
        collection_errors=0,
        rss_bytes=0,
        process_cpu_s=0,
    )
    with pytest.raises(ValueError):
        NetworkHealth(**base, collector_counters={"queue_dropped": -1})
    with pytest.raises(ValueError):
        NetworkHealth(**base, flow_counters={"packets": 2**70})
    assert (
        NetworkHealth(
            **base, collector_counters={"process_exit_code": -15}
        ).collector_counters["process_exit_code"]
        == -15
    )
