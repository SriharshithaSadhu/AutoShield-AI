"""Bounded first-observed-direction flow segments; not CICFlowMeter/nProbe."""

from collections import OrderedDict
from dataclasses import dataclass, field
import uuid, heapq
from .packets import Packet


@dataclass
class Flow:
    id: str
    source: str
    destination: str
    source_port: int | None
    destination_port: int | None
    protocol: int
    first_ns: int
    last_ns: int
    packets: list[int] = field(default_factory=lambda: [0, 0])
    l3_bytes: list[int] = field(default_factory=lambda: [0, 0])
    payload_bytes: list[int] = field(default_factory=lambda: [0, 0])
    payload_unknown_packets: int = 0
    tcp_flags: list[int] = field(default_factory=lambda: [0, 0])
    fins: list[bool] = field(default_factory=lambda: [False, False])
    closing_ns: int | None = None
    minimum_l3: int = 16777216
    maximum_l3: int = 0
    quality: set = field(default_factory=set)
    supporting_packets: list[str] = field(default_factory=list)

    def export(self, reason):
        return dict(
            flow_id=self.id,
            source=self.source,
            destination=self.destination,
            source_port=self.source_port,
            destination_port=self.destination_port,
            protocol=self.protocol,
            first_ns=self.first_ns,
            last_ns=self.last_ns,
            duration_ns=self.last_ns - self.first_ns,
            forward_packets=self.packets[0],
            backward_packets=self.packets[1],
            forward_l3_bytes=self.l3_bytes[0],
            backward_l3_bytes=self.l3_bytes[1],
            forward_transport_payload_bytes=(
                self.payload_bytes[0] if not self.payload_unknown_packets else None
            ),
            backward_transport_payload_bytes=(
                self.payload_bytes[1] if not self.payload_unknown_packets else None
            ),
            payload_unknown_packets=self.payload_unknown_packets,
            forward_tcp_flags=self.tcp_flags[0],
            backward_tcp_flags=self.tcp_flags[1],
            minimum_l3_bytes=self.minimum_l3,
            maximum_l3_bytes=self.maximum_l3,
            termination=reason,
            partial=reason in ["active_timeout", "capacity_eviction", "capture_end"],
            direction="first_observed_packet",
            supporting_packet_ids=self.supporting_packets,
            quality=sorted(self.quality),
            exporter="autoshield_flow_v1",
            retransmitted_packets=None,
        )


class FlowEngine:
    def __init__(
        self, max_flows=1024, idle_s=30, active_s=120, reorder_s=2, fin_grace_s=2
    ):
        if (
            not 1 <= max_flows <= 16384
            or not 0 < idle_s <= 600
            or not idle_s <= active_s <= 3600
            or not 0 <= reorder_s <= 10
            or not 0 <= fin_grace_s <= idle_s
        ):
            raise ValueError("Invalid flow limits")
        self.capacity = max_flows
        self.idle = int(idle_s * 1e9)
        self.active = int(active_s * 1e9)
        self.reorder = int(reorder_s * 1e9)
        self.fin_grace = int(fin_grace_s * 1e9)
        self.flows = OrderedDict()
        self.expirations = []
        self.seen = OrderedDict()
        self.watermark = 0
        self.packet_watermark = 0
        self.counters = dict(
            packets=0,
            unsupported=0,
            late_packets=0,
            out_of_order=0,
            duplicates=0,
            capacity_evictions=0,
            exports=0,
        )

    def _key(self, p):
        return (
            p.protocol,
            tuple(
                sorted(
                    (
                        (p.source, p.source_port or 0),
                        (p.destination, p.destination_port or 0),
                    )
                )
            ),
        )

    def _expiration(self, f):
        times = [
            (f.first_ns + self.active, "active_timeout"),
            (f.last_ns + self.idle, "idle_timeout"),
        ]
        if f.closing_ns is not None:
            times.append((f.closing_ns + self.fin_grace, "tcp_fin_grace"))
        return min(times)

    def advance(self, time_ns):
        self.watermark = max(self.watermark, time_ns)
        cut = self.watermark - self.reorder
        output = []
        while self.expirations and self.expirations[0][0] <= cut:
            deadline, identity, key = heapq.heappop(self.expirations)
            f = self.flows.get(key)
            if f is None or f.id != identity:
                continue
            current, reason = self._expiration(f)
            if deadline != current:
                continue
            output.append(f.export(reason))
            del self.flows[key]
        self.counters["exports"] += len(output)
        return output

    def observe(self, p: Packet):
        if p.event_id in self.seen:
            self.counters["duplicates"] += 1
            return []
        self.seen[p.event_id] = True
        if len(self.seen) > 8192:
            self.seen.popitem(last=False)
        self.counters["packets"] += 1
        if p.time_ns < self.watermark - self.reorder:
            self.counters["late_packets"] += 1
            return []
        if p.time_ns < self.packet_watermark:
            self.counters["out_of_order"] += 1
        self.packet_watermark = max(self.packet_watermark, p.time_ns)
        output = self.advance(p.time_ns)
        if not p.flow_eligible:
            self.counters["unsupported"] += 1
            return output
        key = self._key(p)
        f = self.flows.get(key)
        if f is None:
            if len(self.flows) >= self.capacity:
                _, old = self.flows.popitem(last=False)
                output.append(old.export("capacity_eviction"))
                self.counters["capacity_evictions"] += 1
                self.counters["exports"] += 1
            f = Flow(
                str(uuid.uuid5(uuid.NAMESPACE_URL, "autoshield-flow:" + p.event_id)),
                p.source,
                p.destination,
                p.source_port,
                p.destination_port,
                p.protocol,
                p.time_ns,
                p.time_ns,
            )
            self.flows[key] = f
        self.flows.move_to_end(key)
        direction = 0 if (p.source, p.source_port) == (f.source, f.source_port) else 1
        f.first_ns = min(f.first_ns, p.time_ns)
        f.last_ns = max(f.last_ns, p.time_ns)
        f.packets[direction] += 1
        f.l3_bytes[direction] += p.l3_bytes
        if p.transport_payload_bytes is None:
            f.payload_unknown_packets += 1
        else:
            f.payload_bytes[direction] += p.transport_payload_bytes
        f.minimum_l3 = min(f.minimum_l3, p.l3_bytes)
        f.maximum_l3 = max(f.maximum_l3, p.l3_bytes)
        f.quality.update(p.quality)
        if len(f.supporting_packets) < 16:
            f.supporting_packets.append(p.event_id)
        if p.tcp_flags is not None:
            f.tcp_flags[direction] |= p.tcp_flags
            if p.tcp_flags & 1:
                f.fins[direction] = True
            if all(f.fins) and f.closing_ns is None:
                f.closing_ns = p.time_ns
            if p.tcp_flags & 4:
                output.append(f.export("tcp_rst"))
                del self.flows[key]
                self.counters["exports"] += 1
        if key in self.flows:
            heapq.heappush(self.expirations, (self._expiration(f)[0], f.id, key))
        if len(self.expirations) > 4 * self.capacity:
            self.expirations = [
                (self._expiration(v)[0], v.id, k) for k, v in self.flows.items()
            ]
            heapq.heapify(self.expirations)
        return output

    def finish(self):
        output = [f.export("capture_end") for f in self.flows.values()]
        self.flows.clear()
        self.expirations.clear()
        self.counters["exports"] += len(output)
        return output
