"""Versioned, type-specific network observation DTOs for untrusted ingestion."""

from typing import Annotated, Literal
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator

Mode = Literal["live", "offline_pcap", "reference_fixture"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Provenance(Strict):
    provider: Literal[
        "native_pcap_v1",
        "tshark_fields_v1",
        "suricata_eve_v1",
        "autoshield_flow_v1",
        "autoshield_window_v1",
        "host_socket_v1",
        "sensor_health_v1",
        "behavior_v1",
    ]
    provider_version: str = Field(min_length=1, max_length=80)
    source_id: str = Field(min_length=1, max_length=200)
    mode: Mode
    visibility: list[str] = Field(default_factory=list, max_length=8)


class Core(Strict):
    observation_id: uuid.UUID
    event_time_ns: int = Field(ge=0, le=9223372036854775807)
    interface: str = Field(min_length=1, max_length=120)
    schema_version: Literal["1.0"] = "1.0"
    provenance: Provenance
    quality: list[str] = Field(default_factory=list, max_length=16)


class PacketData(Strict):
    event_id: uuid.UUID
    time_ns: int = Field(ge=0, le=9223372036854775807)
    source: IPvAnyAddress | None
    destination: IPvAnyAddress | None
    protocol: int | None = Field(ge=0, le=255)
    source_port: int | None = Field(ge=0, le=65535)
    destination_port: int | None = Field(ge=0, le=65535)
    wire_bytes: int = Field(ge=0, le=16777216)
    captured_bytes: int = Field(ge=0, le=1048576)
    l3_bytes: int | None = Field(ge=0, le=16777216)
    transport_payload_bytes: int | None = Field(ge=0, le=16777216)
    tcp_flags: int | None = Field(ge=0, le=511)
    quality: list[str] = Field(default_factory=list, max_length=16)

    @model_validator(mode="after")
    def consistent(self):
        if (
            self.captured_bytes > self.wire_bytes
            or self.l3_bytes is not None
            and self.l3_bytes > self.wire_bytes
        ):
            raise ValueError("Inconsistent packet byte lengths")
        if (
            self.source
            and self.destination
            and self.source.version != self.destination.version
        ):
            raise ValueError("Mixed IP families")
        if self.transport_payload_bytes is not None and (
            self.l3_bytes is None or self.transport_payload_bytes > self.l3_bytes
        ):
            raise ValueError("Inconsistent payload length")
        return self


class PacketObservation(Core):
    telemetry_type: Literal["packet_metadata"] = "packet_metadata"
    data: PacketData

    @model_validator(mode="after")
    def binding(self):
        if (
            self.observation_id != self.data.event_id
            or self.event_time_ns != self.data.time_ns
        ):
            raise ValueError("Packet identity/time mismatch")
        return self


class FlowData(Strict):
    flow_id: uuid.UUID
    source: IPvAnyAddress
    destination: IPvAnyAddress
    source_port: int | None = Field(ge=0, le=65535)
    destination_port: int | None = Field(ge=0, le=65535)
    protocol: int = Field(ge=0, le=255)
    first_ns: int = Field(ge=0, le=9223372036854775807)
    last_ns: int = Field(ge=0, le=9223372036854775807)
    duration_ns: int = Field(ge=0)
    forward_packets: int = Field(ge=0)
    backward_packets: int = Field(ge=0)
    forward_l3_bytes: int = Field(ge=0)
    backward_l3_bytes: int = Field(ge=0)
    forward_transport_payload_bytes: int | None = Field(ge=0)
    backward_transport_payload_bytes: int | None = Field(ge=0)
    payload_unknown_packets: int = Field(ge=0)
    forward_tcp_flags: int = Field(ge=0, le=511)
    backward_tcp_flags: int = Field(ge=0, le=511)
    minimum_l3_bytes: int = Field(ge=0)
    maximum_l3_bytes: int = Field(ge=0)
    termination: Literal[
        "tcp_fin_grace",
        "tcp_rst",
        "idle_timeout",
        "active_timeout",
        "capacity_eviction",
        "capture_end",
    ]
    partial: bool
    direction: Literal["first_observed_packet"]
    supporting_packet_ids: list[uuid.UUID] = Field(max_length=16)
    quality: list[str] = Field(max_length=16)
    exporter: Literal["autoshield_flow_v1"]
    retransmitted_packets: None = None

    @model_validator(mode="after")
    def counts(self):
        if (
            self.last_ns - self.first_ns != self.duration_ns
            or self.minimum_l3_bytes > self.maximum_l3_bytes
            or self.forward_packets + self.backward_packets < 1
        ):
            raise ValueError("Invalid flow accounting")
        if self.partial != (
            self.termination in ["active_timeout", "capacity_eviction", "capture_end"]
        ):
            raise ValueError("Incorrect flow completion classification")
        return self


class CompletedFlowObservation(Core):
    telemetry_type: Literal["completed_flow"] = "completed_flow"
    data: FlowData

    @model_validator(mode="after")
    def finished(self):
        if (
            self.observation_id != self.data.flow_id
            or self.event_time_ns != self.data.last_ns
        ):
            raise ValueError("Flow envelope identity/time must match exported flow")
        if self.data.partial:
            raise ValueError("Partial flow cannot be marked completed")
        return self


class ActiveFlowObservation(Core):
    telemetry_type: Literal["active_flow"] = "active_flow"
    data: FlowData

    @model_validator(mode="after")
    def unfinished(self):
        if (
            self.observation_id != self.data.flow_id
            or self.event_time_ns != self.data.last_ns
        ):
            raise ValueError("Flow envelope identity/time must match exported flow")
        if not self.data.partial:
            raise ValueError("Closed flow must use completed_flow")
        return self


class WindowData(Strict):
    window_id: uuid.UUID
    start_ns: int = Field(ge=0, le=9223372036854775807)
    end_ns: int = Field(ge=0, le=9223372036854775807)
    first_packet_ns: int = Field(ge=0, le=9223372036854775807)
    last_packet_ns: int = Field(ge=0, le=9223372036854775807)
    event_time_ns: int = Field(ge=0, le=9223372036854775807)
    span_ns: int = Field(ge=100000000, le=60000000000)
    lateness_ns: int = Field(ge=0, le=10000000000)
    diversity_cap: int = Field(ge=1, le=1024)
    max_open_windows: int = Field(ge=1, le=64)
    partial: bool
    termination: Literal["watermark", "capture_end", "capacity_eviction"]
    left_censored: bool
    packet_count: int = Field(ge=1, le=1000000000)
    ip_bytes: int = Field(ge=0, le=9223372036854775807)
    tcp_packets: int = Field(ge=0, le=1000000000)
    udp_packets: int = Field(ge=0, le=1000000000)
    syn_without_ack: int = Field(ge=0, le=1000000000)
    ack_packets: int = Field(ge=0, le=1000000000)
    fin_packets: int = Field(ge=0, le=1000000000)
    rst_packets: int = Field(ge=0, le=1000000000)
    unknown_tcp_flags: int = Field(ge=0, le=1000000000)
    quality_packets: int = Field(ge=0, le=1000000000)
    distinct_sources_lower_bound: int = Field(ge=0, le=1024)
    distinct_destinations_lower_bound: int = Field(ge=0, le=1024)
    distinct_destination_ports_lower_bound: int = Field(ge=0, le=1024)
    diversity_overflow_observations: int = Field(ge=0, le=1000000000)
    new_flow_segments: int = Field(ge=0, le=1000000000)
    flow_evictions: int = Field(ge=0, le=1000000000)
    supporting_packet_ids: list[uuid.UUID] = Field(max_length=16)
    late_packets_before_export: int = Field(ge=0)
    extractor: Literal["autoshield_window_v1"]
    feature_schema_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    scope: Literal["sensor_interface_global"]

    @model_validator(mode="after")
    def accounting(self):
        if (
            self.end_ns - self.start_ns != self.span_ns
            or not self.start_ns
            <= self.first_packet_ns
            <= self.last_packet_ns
            < self.end_ns
        ):
            raise ValueError("Invalid window time boundaries")
        if self.event_time_ns != (self.last_packet_ns if self.partial else self.end_ns):
            raise ValueError("Invalid window event time")
        if self.partial != (self.left_censored or self.termination != "watermark"):
            raise ValueError("Invalid partial window classification")
        if (
            self.tcp_packets + self.udp_packets > self.packet_count
            or self.unknown_tcp_flags > self.tcp_packets
            or self.syn_without_ack + self.ack_packets
            > self.tcp_packets - self.unknown_tcp_flags
        ):
            raise ValueError("Invalid window protocol/flag accounting")
        if (
            max(
                self.quality_packets,
                self.diversity_overflow_observations,
                self.new_flow_segments,
                self.distinct_sources_lower_bound,
                self.distinct_destinations_lower_bound,
                self.distinct_destination_ports_lower_bound,
            )
            > self.packet_count
            or self.flow_evictions > self.new_flow_segments
        ):
            raise ValueError("Invalid window coverage accounting")
        if (
            max(self.fin_packets, self.rst_packets)
            > self.tcp_packets - self.unknown_tcp_flags
        ):
            raise ValueError("Invalid window flags")
        if (
            max(
                self.distinct_sources_lower_bound,
                self.distinct_destinations_lower_bound,
                self.distinct_destination_ports_lower_bound,
            )
            > self.diversity_cap
        ):
            raise ValueError("Diversity cap violated")
        return self


class WindowObservation(Core):
    telemetry_type: Literal["window_summary"] = "window_summary"
    data: WindowData

    @model_validator(mode="after")
    def binding(self):
        if (
            self.observation_id != self.data.window_id
            or self.event_time_ns != self.data.event_time_ns
        ):
            raise ValueError("Window envelope mismatch")
        return self


class SignatureData(Strict):
    source: IPvAnyAddress
    destination: IPvAnyAddress
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: Literal["TCP", "UDP", "ICMP", "ICMPv6", "OTHER"]
    signature_id: int = Field(ge=0)
    generator_id: int = Field(ge=0)
    revision: int = Field(ge=0)
    message: str = Field(max_length=300)
    category: str = Field(max_length=200)
    severity: int = Field(ge=1, le=255)
    action: str = Field(max_length=40)
    external_flow_id: str | None = Field(default=None, max_length=80)
    verification: Literal["unverified_signature_match"] = "unverified_signature_match"


class SignatureObservation(Core):
    telemetry_type: Literal["signature_alert"] = "signature_alert"
    data: SignatureData


class HealthData(Strict):
    counters: dict[str, int] = Field(max_length=32)
    running: bool
    errors: int = Field(ge=0)
    kernel_packet_drops: int | None = Field(default=None, ge=0)


class HealthObservation(Core):
    telemetry_type: Literal["sensor_health"] = "sensor_health"
    data: HealthData


class SocketData(Strict):
    local_address: IPvAnyAddress
    remote_address: IPvAnyAddress | None
    local_port: int = Field(ge=0, le=65535)
    remote_port: int | None = Field(ge=0, le=65535)
    transport: Literal["tcp", "udp"]
    connection_state: str = Field(max_length=40)


class SocketObservation(Core):
    telemetry_type: Literal["host_socket"] = "host_socket"
    data: SocketData


class BehaviorData(Strict):
    detector_id: Literal["external_behavior_v1"] = "external_behavior_v1"
    category: str = Field(max_length=100)
    explanation: str = Field(max_length=500)
    supporting_observations: list[uuid.UUID] = Field(max_length=32)
    verification: Literal["unverified"] = "unverified"


class BehaviorObservation(Core):
    telemetry_type: Literal["behavioral_observation"] = "behavioral_observation"
    data: BehaviorData


Observation = Annotated[
    PacketObservation
    | CompletedFlowObservation
    | ActiveFlowObservation
    | WindowObservation
    | SignatureObservation
    | HealthObservation
    | SocketObservation
    | BehaviorObservation,
    Field(discriminator="telemetry_type"),
]


from .normalize import wrap_packet, wrap_flow
