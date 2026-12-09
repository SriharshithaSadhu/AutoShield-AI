import struct
import subprocess, sys
from pathlib import Path
from packet_reference import write_pcap
from tools.audit_native_capture_lengths import audit
from tools.audit_native_capture_lengths import wire_flag_counterfactual


def test_full_ip_datagram_with_wire_gap_is_distinct_from_missing_ip_bytes(tmp_path):
    source = tmp_path / "reference.pcap"
    write_pcap(source)
    data = bytearray(source.read_bytes())
    # Emulate retained pre-normalization wire accounting on one otherwise
    # complete packet, without changing any stored IP bytes.
    struct.pack_into("<I", data, 36, 98)
    source.write_bytes(data)
    report = audit(source)
    assert report["counts"]["records"] == 10
    assert report["counts"]["wire_gap_but_ip_complete"] == 1
    assert report["counts"]["declared_ip_datagram_not_fully_stored"] == 1
    assert report["counts"]["tcp_checksum_valid"] == 7
    subprocess.run(
        [
            sys.executable,
            str(
                Path(__file__).resolve().parents[1]
                / "tools/audit_native_capture_lengths.py"
            ),
            "--help",
        ],
        check=True,
        capture_output=True,
        timeout=5,
    )


def test_counterfactual_does_not_admit_partial_flows(tmp_path):
    import json, uuid
    from autoshield.network.packets import decode_packet
    from autoshield.network.flows import FlowEngine
    from packet_reference import ethernet_ipv4

    flow = FlowEngine().observe(
        decode_packet(ethernet_ipv4(flags=4), 1, 98, 1, str(uuid.uuid4()))
    )[0]
    partial = {**flow, "partial": True, "termination": "capture_end"}
    file = tmp_path / "flows.jsonl"
    file.write_text(
        json.dumps({"flow": flow}) + "\n" + json.dumps({"flow": partial}) + "\n"
    )
    result = wire_flag_counterfactual(file)
    assert result["counts"]["current_eligible"] == 0
    assert result["counts"]["wire_flag_only_counterfactual_eligible"] == 1
    assert result["maximum_recovered_share_of_exports"] == 0.5
    assert not result["admission_changed"] and not result["labels_assigned"]
