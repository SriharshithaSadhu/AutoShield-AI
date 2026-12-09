"""Independent arithmetic reference checks; none are live/exporter-equivalence results."""

import uuid, dataclasses
import pytest
from packet_reference import write_pcap, EXPECTED, ethernet_ipv4
from autoshield.network.packets import (
    read_pcap,
    decode_packet,
    parse_tshark_fields,
    TSHARK_FIELDS,
)
from autoshield.network.flows import FlowEngine


@pytest.mark.parametrize(
    "endian,nano", [("<", False), (">", False), ("<", True), (">", True)]
)
def test_reference_packets_and_bounded_flow_semantics(tmp_path, endian, nano):
    path = tmp_path / "reference.pcap"
    write_pcap(path, endian=endian, nano=nano)
    packets = list(read_pcap(path, "reference-fixture"))
    assert len(packets) == 10
    assert (
        not packets[-1].flow_eligible
        and "truncated_transport_header" in packets[-1].quality
    )
    engine = FlowEngine(reorder_s=0)
    out = []
    for packet in packets:
        out += engine.observe(packet)
    out += engine.advance(33_000_000_000)
    assert len(out) == 2 and not engine.flows
    for flow in out:
        expected = EXPECTED["tcp" if flow["protocol"] == 6 else "udp6"]
        assert {k: flow[k] for k in expected} == expected
    assert engine.counters["unsupported"] == 1


def test_flow_lateness_duplicates_capacity_and_rst():
    def packet(t, sport=40000, flags=2):
        return decode_packet(
            ethernet_ipv4(sport=sport, flags=flags),
            int(t * 1e9),
            54,
            1,
            str(uuid.uuid4()),
        )

    engine = FlowEngine(max_flows=1, reorder_s=2)
    p = packet(10)
    assert not engine.observe(p)
    assert not engine.observe(p)
    engine.observe(packet(9))
    assert engine.counters["out_of_order"] == 1
    engine.observe(packet(1))
    assert engine.counters["late_packets"] == 1
    out = engine.observe(packet(11, 40001))
    assert out[0]["termination"] == "capacity_eviction" and out[0]["partial"]
    out = engine.observe(packet(12, 40001, 4))
    assert out[-1]["termination"] == "tcp_rst"
    assert engine.counters["duplicates"] == 1 and len(engine.flows) == 0


def test_tshark_schema_fixture_and_invalid_input(tmp_path):
    row = dict.fromkeys(TSHARK_FIELDS, "")
    row.update(
        {
            "frame.number": "1",
            "frame.time_epoch": "1.000000001",
            "frame.len": "54",
            "frame.cap_len": "54",
            "ip.src": "192.0.2.1",
            "ip.dst": "192.0.2.2",
            "ip.proto": "6",
            "ip.len": "40",
            "ip.hdr_len": "20",
            "tcp.srcport": "40000",
            "tcp.dstport": "443",
            "tcp.flags": "0x0002",
            "tcp.hdr_len": "20",
            "ip.frag_offset": "0",
            "ip.flags.mf": "0",
        }
    )
    packet = parse_tshark_fields(
        "\t".join(row[f] for f in TSHARK_FIELDS), "documented-field-fixture"
    )
    assert (
        packet.time_ns == 1000000001 and packet.l3_bytes == 40 and packet.tcp_flags == 2
    )
    with pytest.raises(ValueError):
        parse_tshark_fields("bad\tfields", "fixture")
    path = tmp_path / "broken.pcap"
    path.write_bytes(b"not PCAP")
    with pytest.raises(ValueError):
        list(read_pcap(path, "fixture"))


def test_active_segments_and_finish_are_explicitly_partial():
    engine = FlowEngine(idle_s=2, active_s=3, reorder_s=0)
    for t in [1, 2, 3]:
        engine.observe(
            decode_packet(ethernet_ipv4(), int(t * 1e9), 54, 1, str(uuid.uuid4()))
        )
    out = engine.advance(4_000_000_000)
    assert out[0]["termination"] == "active_timeout" and out[0]["partial"]
