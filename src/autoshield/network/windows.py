"""Bounded sensor/interface IP windows, independently versioned from flows.

Fixed event-time buckets; no packet after bucket end contributes to its values.
Counts describe observed packets, never inferred connections or ground truth.
"""

from dataclasses import dataclass, field
from collections import Counter
import hashlib, json, math, uuid

FEATURES = (
    "log1p_packets_per_s",
    "log1p_ip_bytes_per_s",
    "tcp_fraction",
    "udp_fraction",
    "syn_without_ack_fraction",
    "ack_flag_fraction",
    "fin_flag_fraction",
    "rst_flag_fraction",
    "log1p_source_diversity_lower_bound",
    "log1p_destination_diversity_lower_bound",
    "log1p_destination_port_diversity_lower_bound",
    "diversity_capped",
)


def contract():
    result = {
        "profile": "autoshield_window12_v1",
        "schema_version": "1.0",
        "extractor": "autoshield_window_v1",
        "feature_ids": list(FEATURES),
        "window_seconds": 1,
        "alignment": "UTC epoch multiples; absolute time is investigation metadata, not a feature",
        "lateness_seconds": 2,
        "max_open_windows": 8,
        "diversity_set_cap": 128,
        "scope": "one sensor/interface, aggregate IP packets, no host role assumption",
        "closure": "event watermark minus lateness; first left-censored and EOF/capacity windows partial; no empty bucket or future EOF timeout fabrication",
        "eligibility": "Complete nonempty window with all observed TCP flags available; feature-computable only, no qualified model",
        "protocol_semantics": "Observed IP packet and declared IP-byte counts; flags counted per packet, not connection success; SYN-without-ACK is an observed attempt indicator, not a unique connection",
        "overflow": "Distinct counts are lower bounds once capped. Overflow observations can repeat; not estimated unique cardinality.",
        "quality": "Flagged packets remain counted where IP metadata exists; quality/unknown flags/late/drop counters stay explicit. Kernel loss may be unknown.",
        "resource_semantics": "Flow creations/evictions are operational metadata only, excluded from ML vector and not evidence of maliciousness",
        "preprocessing": "float64, log1p nonnegative rates/diversities and fractions over accepted IP packets; no fitted scaling, identifiers or labels",
        "qualification": "Untrained experimental representation",
    }
    result["schema_sha256"] = hashlib.sha256(
        json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return result


@dataclass
class Bucket:
    start: int
    end: int
    first: int
    last: int
    packets: int = 0
    ip_bytes: int = 0
    tcp: int = 0
    udp: int = 0
    syn_without_ack: int = 0
    ack: int = 0
    fin: int = 0
    rst: int = 0
    unknown_tcp_flags: int = 0
    quality_packets: int = 0
    new_flow_segments: int = 0
    flow_evictions: int = 0
    diversity_overflow_observations: int = 0
    sources: set = field(default_factory=set)
    destinations: set = field(default_factory=set)
    ports: set = field(default_factory=set)
    supporting: list = field(default_factory=list)
    left_censored: bool = False


class WindowEngine:
    def __init__(
        self,
        source_id,
        span_s=1,
        lateness_s=2,
        max_windows=8,
        diversity_cap=128,
        observation_start_ns=None,
    ):
        if (
            not 0.1 <= span_s <= 60
            or not 0 <= lateness_s <= 10
            or not 1 <= max_windows <= 64
            or not 1 <= diversity_cap <= 1024
        ):
            raise ValueError("Invalid bounded window configuration")
        self.source_id = source_id
        self.span = int(span_s * 1e9)
        self.lateness = int(lateness_s * 1e9)
        self.capacity = max_windows
        self.diversity_cap = diversity_cap
        self.start = observation_start_ns
        self.watermark = 0
        self.finished = False
        self.capacity_closed_through = -1
        self.buckets = {}
        self.counters = Counter(
            input_packets=0,
            accepted_ip_packets=0,
            rejected_ip_metadata=0,
            late_packets=0,
            capacity_rejected_packets=0,
            capacity_partial_windows=0,
            exported_windows=0,
            peak_open_windows=0,
        )

    def export(self, bucket, reason):
        partial = bucket.left_censored or reason in ("capture_end", "capacity_eviction")
        self.counters["exported_windows"] += 1
        return {
            "window_id": str(
                uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"window-v1:{self.source_id}:{bucket.start}:{self.span}",
                )
            ),
            "start_ns": bucket.start,
            "end_ns": bucket.end,
            "first_packet_ns": bucket.first,
            "last_packet_ns": bucket.last,
            "event_time_ns": bucket.last if partial else bucket.end,
            "span_ns": self.span,
            "lateness_ns": self.lateness,
            "diversity_cap": self.diversity_cap,
            "max_open_windows": self.capacity,
            "partial": partial,
            "termination": reason,
            "left_censored": bucket.left_censored,
            "packet_count": bucket.packets,
            "ip_bytes": bucket.ip_bytes,
            "tcp_packets": bucket.tcp,
            "udp_packets": bucket.udp,
            "syn_without_ack": bucket.syn_without_ack,
            "ack_packets": bucket.ack,
            "fin_packets": bucket.fin,
            "rst_packets": bucket.rst,
            "unknown_tcp_flags": bucket.unknown_tcp_flags,
            "quality_packets": bucket.quality_packets,
            "distinct_sources_lower_bound": len(bucket.sources),
            "distinct_destinations_lower_bound": len(bucket.destinations),
            "distinct_destination_ports_lower_bound": len(bucket.ports),
            "diversity_overflow_observations": bucket.diversity_overflow_observations,
            "new_flow_segments": bucket.new_flow_segments,
            "flow_evictions": bucket.flow_evictions,
            "supporting_packet_ids": list(bucket.supporting),
            "late_packets_before_export": self.counters["late_packets"],
            "extractor": "autoshield_window_v1",
            "feature_schema_sha256": contract()["schema_sha256"],
            "scope": "sensor_interface_global",
        }

    def advance(self, time_ns):
        self.watermark = max(self.watermark, time_ns)
        cutoff = self.watermark - self.lateness
        keys = sorted(k for k, b in self.buckets.items() if b.end <= cutoff)
        return [self.export(self.buckets.pop(k), "watermark") for k in keys]

    def observe(self, packet, new_flows=0, flow_evictions=0):
        if self.finished:
            raise RuntimeError(
                "Capture boundary finalized; start a new window engine/session"
            )
        self.counters["input_packets"] += 1
        output = self.advance(packet.time_ns)
        if (
            packet.source is None
            or packet.destination is None
            or packet.l3_bytes is None
        ):
            self.counters["rejected_ip_metadata"] += 1
            return output
        start = packet.time_ns // self.span * self.span
        if start <= self.capacity_closed_through:
            self.counters["capacity_rejected_packets"] += 1
            return output
        if start + self.span <= self.watermark - self.lateness:
            self.counters["late_packets"] += 1
            return output
        if self.start is None:
            self.start = packet.time_ns
        if start not in self.buckets:
            if len(self.buckets) >= self.capacity:
                oldest = min(self.buckets)
                output.append(
                    self.export(self.buckets.pop(oldest), "capacity_eviction")
                )
                self.capacity_closed_through = max(self.capacity_closed_through, oldest)
                self.counters["capacity_partial_windows"] += 1
            self.buckets[start] = Bucket(
                start,
                start + self.span,
                packet.time_ns,
                packet.time_ns,
                left_censored=start < self.start,
            )
        b = self.buckets[start]
        b.first = min(b.first, packet.time_ns)
        b.last = max(b.last, packet.time_ns)
        b.packets += 1
        b.ip_bytes += packet.l3_bytes
        b.new_flow_segments += new_flows
        b.flow_evictions += flow_evictions
        b.quality_packets += bool(packet.quality)
        if packet.protocol == 6:
            b.tcp += 1
            if packet.tcp_flags is None or not packet.flow_eligible:
                b.unknown_tcp_flags += 1
            else:
                b.syn_without_ack += bool(
                    packet.tcp_flags & 2 and not packet.tcp_flags & 16
                )
                b.ack += bool(packet.tcp_flags & 16)
                b.fin += bool(packet.tcp_flags & 1)
                b.rst += bool(packet.tcp_flags & 4)
        if packet.protocol == 17:
            b.udp += 1
        overflow = False
        for values, value in (
            (b.sources, packet.source),
            (b.destinations, packet.destination),
            (b.ports, packet.destination_port),
        ):
            if value is None or value in values:
                continue
            if len(values) < self.diversity_cap:
                values.add(value)
            else:
                overflow = True
        b.diversity_overflow_observations += overflow
        if len(b.supporting) < 16:
            b.supporting.append(packet.event_id)
        self.counters["accepted_ip_packets"] += 1
        self.counters["peak_open_windows"] = max(
            self.counters["peak_open_windows"], len(self.buckets)
        )
        return output

    def finish(self):
        if self.finished:
            return []
        rows = [
            self.export(self.buckets[k], "capture_end") for k in sorted(self.buckets)
        ]
        self.buckets.clear()
        self.finished = True
        return rows


def transform(row):
    if (
        row.get("extractor") != "autoshield_window_v1"
        or row.get("feature_schema_sha256") != contract()["schema_sha256"]
    ):
        raise ValueError("Window extractor/schema mismatch")
    if row["partial"] or row["unknown_tcp_flags"] or row["packet_count"] <= 0:
        raise ValueError("Incomplete window or unavailable observed TCP flags")
    if (
        row["span_ns"] != 1000000000
        or row["lateness_ns"] != 2000000000
        or row["diversity_cap"] != 128
    ):
        raise ValueError("Window12 v1 requires one-second observation semantics")
    n = row["packet_count"]
    seconds = row["span_ns"] / 1e9
    values = (
        [math.log1p(n / seconds), math.log1p(row["ip_bytes"] / seconds)]
        + [
            row[k] / n
            for k in (
                "tcp_packets",
                "udp_packets",
                "syn_without_ack",
                "ack_packets",
                "fin_packets",
                "rst_packets",
            )
        ]
        + [
            math.log1p(row[k])
            for k in (
                "distinct_sources_lower_bound",
                "distinct_destinations_lower_bound",
                "distinct_destination_ports_lower_bound",
            )
        ]
        + [float(row["diversity_overflow_observations"] > 0)]
    )
    return values


def wrap_window(row, interface, source_id, mode):
    return {
        "observation_id": row["window_id"],
        "event_time_ns": row["event_time_ns"],
        "interface": interface,
        "schema_version": "1.0",
        "telemetry_type": "window_summary",
        "provenance": {
            "provider": "autoshield_window_v1",
            "provider_version": "1",
            "source_id": source_id,
            "mode": mode,
            "visibility": [
                "Observed IP metadata only; aggregate scope, capped diversity, packet loss may be unknown."
            ],
        },
        "quality": ["partial_window"] if row["partial"] else [],
        "data": row,
    }
