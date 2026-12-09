"""Explicitly constructed engineering packet fixtures, never live traffic."""

import ipaddress, struct


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    value = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def ethernet_ipv4(
    src="192.0.2.1",
    dst="192.0.2.2",
    sport=40000,
    dport=443,
    flags=2,
    payload=b"",
    proto=6,
):
    a = ipaddress.ip_address(src).packed
    b = ipaddress.ip_address(dst).packed
    transport = (
        struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 4096, 0, 0)
        + payload
        if proto == 6
        else struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    )
    pseudo = a + b + struct.pack("!BBH", 0, proto, len(transport))
    offset = 16 if proto == 6 else 6
    transport = (
        transport[:offset]
        + struct.pack("!H", checksum(pseudo + transport))
        + transport[offset + 2 :]
    )
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 1, 0, 64, proto, 0, a, b
    )
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return b"\x02\0\0\0\0\x02\x02\0\0\0\0\x01\x08\0" + ip + transport


def ethernet_ipv6(
    src="2001:db8::1", dst="2001:db8::2", sport=12345, dport=53, payload=b"query"
):
    a = ipaddress.ip_address(src).packed
    b = ipaddress.ip_address(dst).packed
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    pseudo = a + b + struct.pack("!I3xB", len(udp), 17)
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp)) + udp[8:]
    return (
        b"\x02\0\0\0\0\x02\x02\0\0\0\0\x01\x86\xdd"
        + struct.pack("!IHBB16s16s", 6 << 28, len(udp), 17, 64, a, b)
        + udp
    )


def reference_packets():
    a = "192.0.2.1"
    b = "192.0.2.2"
    return [
        (1_000_000_000, ethernet_ipv4(), None),
        (1_100_000_000, ethernet_ipv4(b, a, 443, 40000, 18), None),
        (1_200_000_000, ethernet_ipv4(flags=24, payload=b"hello"), None),
        (1_300_000_000, ethernet_ipv4(b, a, 443, 40000, 16), None),
        (1_400_000_000, ethernet_ipv4(flags=17), None),
        (1_500_000_000, ethernet_ipv4(b, a, 443, 40000, 17), None),
        (1_600_000_000, ethernet_ipv4(flags=16), None),
        (2_000_000_000, ethernet_ipv6(), None),
        (
            2_100_000_000,
            ethernet_ipv6("2001:db8::2", "2001:db8::1", 53, 12345, b"reply!"),
            None,
        ),
        (3_000_000_000, ethernet_ipv4()[:42], 54),
    ]


def write_pcap(path, records=None, endian="<", nano=False):
    records = reference_packets() if records is None else records
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    with path.open("wb") as f:
        f.write(struct.pack(endian + "IHHiiii", magic, 2, 4, 0, 0, 65535, 1))
        for ns, data, wire in records:
            sec, frac = divmod(ns, 1000000000)
            frac = frac if nano else frac // 1000
            f.write(
                struct.pack(endian + "IIII", sec, frac, len(data), wire or len(data))
            )
            f.write(data)


EXPECTED = {
    "tcp": {
        "forward_packets": 4,
        "backward_packets": 3,
        "forward_l3_bytes": 165,
        "backward_l3_bytes": 120,
        "forward_transport_payload_bytes": 5,
        "backward_transport_payload_bytes": 0,
        "duration_ns": 600000000,
        "forward_tcp_flags": 27,
        "backward_tcp_flags": 19,
        "termination": "tcp_fin_grace",
    },
    "udp6": {
        "forward_packets": 1,
        "backward_packets": 1,
        "forward_l3_bytes": 53,
        "backward_l3_bytes": 54,
        "forward_transport_payload_bytes": 5,
        "backward_transport_payload_bytes": 6,
        "duration_ns": 100000000,
        "termination": "idle_timeout",
    },
}
