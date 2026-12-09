"""Independent, bounded Ethernet-PCAP completeness/checksum audit; no labels.

Reads existing source bytes locally; outputs aggregate counts, never payloads.
Checksums are consistency checks, not authenticity or attack ground truth.
"""

from pathlib import Path
from collections import Counter
import argparse, json, struct, hashlib


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024**2), b""):
            digest.update(block)
    return digest.hexdigest()


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    value = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def audit(path, max_packets=1000000):
    count = Counter()
    gaps = Counter()
    with Path(path).open("rb") as source:
        header = source.read(24)
        endian = {
            b"\xd4\xc3\xb2\xa1": "<",
            b"\xa1\xb2\xc3\xd4": ">",
            b"\x4d\x3c\xb2\xa1": "<",
            b"\xa1\xb2\x3c\x4d": ">",
        }.get(header[:4])
        if not endian or len(header) != 24:
            raise ValueError("Classic PCAP required")
        snap, link = struct.unpack(endian + "II", header[16:])
        if link != 1 or not 0 < snap <= 1048576:
            raise ValueError(
                "This independent audit supports bounded Ethernet PCAP only"
            )
        for _ in range(max_packets):
            record = source.read(16)
            if not record:
                break
            if len(record) != 16:
                raise ValueError("Truncated record")
            _, _, cap, wire = struct.unpack(endian + "IIII", record)
            if cap > snap or cap > 1048576 or wire < cap:
                raise ValueError("Invalid record bounds")
            data = source.read(cap)
            if len(data) != cap:
                raise ValueError("Truncated stored bytes")
            count["records"] += 1
            gaps[wire - cap] += 1
            if wire > cap:
                count["wire_exceeds_stored"] += 1
            if cap < 14:
                count["short_link_header"] += 1
                continue
            offset = 14
            ether = struct.unpack_from("!H", data, 12)[0]
            for _ in range(2):
                if ether not in (0x8100, 0x88A8):
                    break
                if cap < offset + 4:
                    raise ValueError("Short VLAN header")
                ether = struct.unpack_from("!H", data, offset + 2)[0]
                offset += 4
            if ether != 0x0800:
                count["not_ipv4"] += 1
                continue
            if cap < offset + 20:
                count["short_ip_header"] += 1
                continue
            ihl = (data[offset] & 15) * 4
            total = struct.unpack_from("!H", data, offset + 2)[0]
            if data[offset] >> 4 != 4 or ihl < 20 or total < ihl or cap < offset + ihl:
                count["invalid_ip_header"] += 1
                continue
            count["ipv4_headers"] += 1
            count[
                (
                    "ip_header_checksum_valid"
                    if checksum(data[offset : offset + ihl]) == 0
                    else "ip_header_checksum_invalid"
                )
            ] += 1
            if cap < offset + total:
                count["declared_ip_datagram_not_fully_stored"] += 1
                continue
            count["declared_ip_datagram_fully_stored"] += 1
            if wire > cap:
                count["wire_gap_but_ip_complete"] += 1
            if struct.unpack_from("!H", data, offset + 6)[0] & 0x3FFF:
                count["fragmented_not_transport_verified"] += 1
                continue
            proto = data[offset + 9]
            segment = data[offset + ihl : offset + total]
            if proto not in (6, 17):
                count["other_protocol_not_transport_verified"] += 1
                continue
            if len(segment) < (20 if proto == 6 else 8):
                count["short_transport"] += 1
                continue
            name = "tcp" if proto == 6 else "udp"
            if proto == 17:
                length = struct.unpack_from("!H", segment, 4)[0]
                if length < 8 or length > len(segment):
                    count["invalid_udp_length"] += 1
                    continue
                segment = segment[:length]
                if segment[6:8] == b"\0\0":
                    count["udp_checksum_not_supplied"] += 1
                    continue
            pseudo = data[offset + 12 : offset + 20] + struct.pack(
                "!BBH", 0, proto, len(segment)
            )
            count[
                (
                    name + "_checksum_valid"
                    if checksum(pseudo + segment) == 0
                    else name + "_checksum_invalid"
                )
            ] += 1
        else:
            if source.read(1):
                raise ValueError("Audit packet budget exceeded")
    return {
        "source_sha256": sha(path),
        "counts": dict(count),
        "wire_minus_stored_histogram": dict(gaps),
        "scope": "Independent stored-IPv4-byte and checksum audit. A complete valid datagram can coexist with a link-layer wire-length discrepancy. Checksums do not verify labels, source authenticity, chronology or capture completeness. No source correction, admission change, labels or model scores.",
    }


def wire_flag_counterfactual(flow_jsonl):
    from autoshield.network.native import transform

    count = Counter(current_eligible=0, wire_flag_only_counterfactual_eligible=0)
    failures = Counter()
    with Path(flow_jsonl).open() as source:
        for line in source:
            flow = json.loads(line)["flow"]
            count["exported"] += 1
            if count["exported"] > 1000000:
                raise ValueError("Counterfactual flow budget exceeded")
            count["partial" if flow["partial"] else "completed"] += 1
            try:
                transform(flow)
                count["current_eligible"] += 1
            except ValueError:
                pass
            adjusted = {
                **flow,
                "quality": [q for q in flow["quality"] if q != "capture_truncated"],
            }
            try:
                transform(adjusted)
                count["wire_flag_only_counterfactual_eligible"] += 1
            except ValueError as exc:
                failures[str(exc)] += 1
    return {
        "counts": dict(count),
        "counterfactual_other_failures": dict(failures),
        "maximum_recovered_share_of_exports": (
            count["wire_flag_only_counterfactual_eligible"] / count["exported"]
            if count["exported"]
            else None
        ),
        "admission_changed": False,
        "labels_assigned": False,
        "scope": "Read-only copied development flow records. Hypothetical removal of one quality flag is not validation, a source correction, or permission to train.",
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pcap", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument(
        "--flow-jsonl",
        type=Path,
        help="Optional native preparation output for a read-only one-flag counterfactual",
    )
    a = p.parse_args()
    r = audit(a.pcap)
    if a.flow_jsonl:
        r["wire_flag_counterfactual"] = wire_flag_counterfactual(a.flow_jsonl)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(r, indent=2))
    print(json.dumps(r, indent=2))
