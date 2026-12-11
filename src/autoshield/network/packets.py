"""Bounded classic-PCAP and link/IP/transport header parsing.

Only header metadata leaves this module. It never persists packet bytes.
PCAPNG, IP reassembly and encrypted transport interpretation are unsupported.
"""

from dataclasses import dataclass
from pathlib import Path
from decimal import Decimal
import ipaddress, struct, uuid


@dataclass(frozen=True)
class Packet:
    event_id: str
    time_ns: int
    source: str | None
    destination: str | None
    protocol: int | None
    source_port: int | None
    destination_port: int | None
    wire_bytes: int
    captured_bytes: int
    l3_bytes: int | None
    transport_payload_bytes: int | None
    tcp_flags: int | None
    quality: tuple[str, ...] = ()

    def metadata(self):
        # All fields are immutable primitives/tuples. Avoid recursive deepcopy
        # on every captured packet while returning a separate mutable envelope.
        return {name: getattr(self, name) for name in self.__dataclass_fields__}

    @property
    def flow_eligible(self):
        return (
            self.source is not None
            and self.destination is not None
            and self.protocol in (6, 17, 1, 58)
            and self.l3_bytes is not None
            and (
                self.protocol not in (6, 17)
                or (self.source_port is not None and self.destination_port is not None)
            )
            and (self.protocol != 6 or self.tcp_flags is not None)
            and not any(
                q in self.quality
                for q in [
                    "fragmented",
                    "truncated_transport_header",
                    "malformed_header",
                    "unsupported_ipv6_extension",
                    "truncated_ip_header",
                ]
            )
        )


def decode_packet(
    data: bytes, time_ns: int, wire_bytes: int, linktype: int, event_id: str
) -> Packet:
    if time_ns < 0 or wire_bytes < len(data):
        raise ValueError("Invalid packet timestamp or lengths")
    source = destination = None
    protocol = sp = dp = l3 = payload = flags = None
    q = []
    offset = 0
    ether = None
    if len(data) < wire_bytes:
        q.append("capture_truncated")
    try:
        if linktype == 1:
            if len(data) < 14:
                raise EOFError("truncated_link_header")
            ether = struct.unpack_from("!H", data, 12)[0]
            offset = 14
            for _ in range(2):
                if ether not in (0x8100, 0x88A8):
                    break
                if len(data) < offset + 4:
                    raise EOFError("truncated_link_header")
                ether = struct.unpack_from("!H", data, offset + 2)[0]
                offset += 4
        elif linktype in (0, 108):
            if len(data) < 4:
                raise EOFError("truncated_link_header")
            offset = 4
        elif linktype == 113:
            if len(data) < 16:
                raise EOFError("truncated_link_header")
            ether = struct.unpack_from("!H", data, 14)[0]
            offset = 16
        elif linktype == 276:
            if len(data) < 20:
                raise EOFError("truncated_link_header")
            ether = struct.unpack_from("!H", data, 0)[0]
            offset = 20
        elif linktype not in (101, 228, 229):
            raise ValueError("Unsupported capture linktype")
        if ether is not None and ether not in (0x0800, 0x86DD):
            return Packet(
                event_id,
                time_ns,
                None,
                None,
                None,
                None,
                None,
                wire_bytes,
                len(data),
                None,
                None,
                None,
                tuple(q + ["non_ip"]),
            )
        if len(data) <= offset:
            raise EOFError("truncated_ip_header")
        version = data[offset] >> 4
        if ether in (0x0800, 0x86DD) and version != (4 if ether == 0x0800 else 6):
            raise ValueError("EtherType/IP version mismatch")
        if version == 4:
            if len(data) < offset + 20:
                raise EOFError("truncated_ip_header")
            ihl = (data[offset] & 15) * 4
            l3 = struct.unpack_from("!H", data, offset + 2)[0]
            if ihl < 20 or l3 < ihl or l3 > wire_bytes - offset:
                raise ValueError("Malformed IPv4 length")
            if len(data) < offset + ihl:
                raise EOFError("truncated_ip_header")
            source = str(ipaddress.IPv4Address(data[offset + 12 : offset + 16]))
            destination = str(ipaddress.IPv4Address(data[offset + 16 : offset + 20]))
            protocol = data[offset + 9]
            fragmented = bool(struct.unpack_from("!H", data, offset + 6)[0] & 0x3FFF)
            transport = offset + ihl
            remaining = l3 - ihl
        elif version == 6:
            if len(data) < offset + 40:
                raise EOFError("truncated_ip_header")
            plen = struct.unpack_from("!H", data, offset + 4)[0]
            l3 = 40 + plen
            if not plen or l3 > wire_bytes - offset:
                raise ValueError("Unsupported jumbogram or malformed IPv6 length")
            source = str(ipaddress.IPv6Address(data[offset + 8 : offset + 24]))
            destination = str(ipaddress.IPv6Address(data[offset + 24 : offset + 40]))
            protocol = data[offset + 6]
            transport = offset + 40
            remaining = plen
            fragmented = False
            for _ in range(8):
                if protocol not in (0, 43, 44, 51, 60):
                    break
                if len(data) < transport + 2:
                    raise EOFError("truncated_ip_header")
                nxt = data[transport]
                length = (
                    8
                    if protocol == 44
                    else (
                        (data[transport + 1] + 2) * 4
                        if protocol == 51
                        else (data[transport + 1] + 1) * 8
                    )
                )
                if length > remaining or len(data) < transport + length:
                    raise EOFError("truncated_ip_header")
                if protocol == 44:
                    fragmented = bool(
                        struct.unpack_from("!H", data, transport + 2)[0] & 0xFFF9
                    )
                transport += length
                remaining -= length
                protocol = nxt
            if protocol in (0, 43, 44, 50, 51, 60):
                q.append("unsupported_ipv6_extension")
        else:
            raise ValueError("Unsupported IP version")
        if fragmented:
            q.append("fragmented")
        elif protocol in (6, 17):
            minimum = 20 if protocol == 6 else 8
            if remaining < minimum:
                raise ValueError("Malformed transport length")
            if len(data) < transport + minimum:
                raise EOFError("truncated_transport_header")
            sp, dp = struct.unpack_from("!HH", data, transport)
            if protocol == 6:
                hlen = (data[transport + 12] >> 4) * 4
                if hlen < 20 or hlen > remaining:
                    raise ValueError("Malformed TCP header")
                if len(data) < transport + hlen:
                    raise EOFError("truncated_transport_header")
                flags = ((data[transport + 12] & 1) << 8) | data[transport + 13]
                payload = remaining - hlen
            else:
                ulen = struct.unpack_from("!H", data, transport + 4)[0]
                if ulen < 8 or ulen > remaining:
                    raise ValueError("Malformed UDP length")
                payload = ulen - 8
        elif protocol in (1, 58):
            if remaining < 4:
                raise ValueError("Malformed ICMP header")
            if len(data) < transport + 4:
                raise EOFError("truncated_transport_header")
            q.append("icmp_grouping_without_echo_identifier")
        else:
            q.append("unsupported_transport")
    except EOFError as exc:
        q.append(str(exc))
    except (ValueError, struct.error):
        q.append("malformed_header")
    return Packet(
        event_id,
        time_ns,
        source,
        destination,
        protocol,
        sp,
        dp,
        wire_bytes,
        len(data),
        l3,
        payload,
        flags,
        tuple(q),
    )


def read_pcap(path: Path, source_identity: str, max_packets=1000000):
    """Classic PCAP only; timestamps preserve integer micro/nanosecond precision."""
    with Path(path).open("rb") as f:
        header = f.read(24)
        formats = {
            b"\xd4\xc3\xb2\xa1": ("<", 1000),
            b"\xa1\xb2\xc3\xd4": (">", 1000),
            b"\x4d\x3c\xb2\xa1": ("<", 1),
            b"\xa1\xb2\x3c\x4d": (">", 1),
        }
        if len(header) != 24 or header[:4] not in formats:
            raise ValueError("Expected classic PCAP; PCAPNG requires TShark conversion")
        endian, scale = formats[header[:4]]
        major, minor, _, _, snap, link = struct.unpack(endian + "HHiiii", header[4:])
        if (major, minor) != (2, 4) or not 0 < snap <= 1048576:
            raise ValueError("Unsupported PCAP header/snap length")
        for number in range(max_packets):
            record = f.read(16)
            if not record:
                return
            if len(record) != 16:
                raise ValueError("Truncated PCAP record header")
            sec, frac, cap, wire = struct.unpack(endian + "IIII", record)
            if (
                cap > snap
                or cap > 1048576
                or wire < cap
                or wire > 16777216
                or frac >= 1000000000 // scale
            ):
                raise ValueError("Invalid PCAP record lengths/timestamp")
            data = f.read(cap)
            if len(data) != cap:
                raise ValueError("Truncated PCAP record data")
            identity = str(
                uuid.uuid5(uuid.NAMESPACE_URL, source_identity + ":" + str(number + 1))
            )
            yield decode_packet(
                data, sec * 1000000000 + frac * scale, wire, link & 0xFFFF, identity
            )
        if f.read(1):
            raise ValueError("PCAP packet budget exceeded")


# Only metadata fields are requested. Neither payload nor decoded application
# strings are exported to Python, persisted, or transmitted by this provider.
TSHARK_FIELDS = (
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.cap_len",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "ip.proto",
    "ipv6.nxt",
    "ip.len",
    "ipv6.plen",
    "ip.hdr_len",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.flags",
    "tcp.hdr_len",
    "ip.frag_offset",
    "ip.flags.mf",
)


def parse_tshark_fields(line: str, source_identity: str) -> Packet:
    parts = line.rstrip("\r\n").split("\t")
    if len(parts) != len(TSHARK_FIELDS):
        raise ValueError("TShark field count mismatch")
    d = dict(zip(TSHARK_FIELDS, parts))

    def integer(key):
        value = d[key]
        if not value:
            return None
        # TShark 5 emits boolean bit fields as True/False; older releases and
        # documented fixtures can use 1/0. These are equivalent header values.
        if value.lower() in ("true", "false"):
            return int(value.lower() == "true")
        return int(value, 0) if value.startswith("0x") else int(value)

    ns = int(Decimal(d["frame.time_epoch"]) * 1000000000)
    wire = integer("frame.len")
    captured = integer("frame.cap_len")
    if (
        ns < 0
        or wire is None
        or captured is None
        or not 0 <= captured <= wire <= 16777216
    ):
        raise ValueError("Invalid packet lengths/time")
    src = d["ip.src"] or d["ipv6.src"]
    dst = d["ip.dst"] or d["ipv6.dst"]
    q = []
    if not src or not dst:
        raise ValueError("No supported IP header")
    src = str(ipaddress.ip_address(src))
    dst = str(ipaddress.ip_address(dst))
    proto = integer("ip.proto") if d["ip.src"] else integer("ipv6.nxt")
    l3 = (
        integer("ip.len")
        if d["ip.src"]
        else 40 + integer("ipv6.plen") if d["ipv6.plen"] else None
    )
    if l3 is not None and not 0 < l3 <= wire:
        raise ValueError("Malformed declared IP length")
    if captured < wire:
        q.append("capture_truncated")
    fragmented = (integer("ip.frag_offset") or 0) > 0 or (
        integer("ip.flags.mf") or 0
    ) > 0
    if fragmented:
        q.append("fragmented")
    if not d["ip.src"] and proto in (0, 43, 44, 50, 51, 60):
        q.append("unsupported_ipv6_extension")
    sp = (
        integer("tcp.srcport")
        if proto == 6
        else integer("udp.srcport") if proto == 17 else None
    )
    dp = (
        integer("tcp.dstport")
        if proto == 6
        else integer("udp.dstport") if proto == 17 else None
    )
    flags = integer("tcp.flags") if proto == 6 else None
    payload = None
    if proto in (6, 17) and (
        sp is None or dp is None or (proto == 6 and flags is None)
    ):
        q.append("truncated_transport_header")
    # IPv6 extension lengths are deliberately not guessed in this adapter.
    if d["ip.src"] and l3 is not None and integer("ip.hdr_len") is not None:
        th = integer("tcp.hdr_len") if proto == 6 else 8 if proto == 17 else None
        if th is not None:
            payload = l3 - integer("ip.hdr_len") - th
        if payload is not None and payload < 0:
            raise ValueError("Malformed payload length")
    return Packet(
        str(uuid.uuid5(uuid.NAMESPACE_URL, source_identity + ":" + d["frame.number"])),
        ns,
        src,
        dst,
        proto,
        sp,
        dp,
        wire,
        captured,
        l3,
        payload,
        flags,
        tuple(q),
    )
