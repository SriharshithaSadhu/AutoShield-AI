"""Authenticated, provenance-separated network events and investigation API."""

from datetime import datetime, timezone, timedelta
import hashlib, secrets, time, uuid
from typing import Literal
from fastapi import Depends, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator
from sqlalchemy import select, func, delete
from .store import (
    Sensor,
    SensorSource,
    NetworkEvent,
    Detection,
    Incident,
    ObservedAsset,
    Relationship,
    Audit,
    asdict,
)
from .network_intelligence import enrich, provider_status
from autoshield.network.events import Observation, Mode
from autoshield.network.providers import capture_inventory
from autoshield.network.compatibility import compatibility_matrix

EVENT_LIMIT = 50000


class Enroll(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=100)
    interface: str = Field(min_length=1, max_length=120)
    provider: Literal["native_pcap_v1", "tshark_fields_v1", "suricata_eve_v1"]
    mode: Mode
    authorized_source: Literal[True]


class NetworkHealth(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    collecting: bool
    observed_events: int = Field(ge=0)
    queue_dropped: int = Field(ge=0)
    packet_queue_dropped: int = Field(default=0, ge=0)
    summary_queue_dropped: int = Field(default=0, ge=0)
    window_queue_dropped: int = Field(default=0, ge=0)
    delivery_errors: int = Field(ge=0)
    queue_depth: int = Field(ge=0, le=1024)
    collection_errors: int = Field(ge=0)
    rss_bytes: int = Field(ge=0)
    process_cpu_s: float = Field(ge=0)
    kernel_packet_drops: int | None = Field(default=None, ge=0)
    mode: Literal["network_metadata_only"] = "network_metadata_only"

    collector_counters: dict[str, int] = Field(default_factory=dict, max_length=32)
    flow_counters: dict[str, int] = Field(default_factory=dict, max_length=32)
    window_counters: dict[str, int] = Field(default_factory=dict, max_length=32)
    flow_state_capacity: int = Field(default=1024, ge=1, le=16384)
    peak_flow_occupancy: int = Field(default=0, ge=0, le=16384)
    delivery_policy: Literal["unreported", "fifo", "resolution_priority"] = "unreported"
    queue_wait_p95_ms: float | None = Field(default=None, ge=0)
    serialization_p95_ms: float | None = Field(default=None, ge=0)
    http_roundtrip_p95_ms: float | None = Field(default=None, ge=0)
    capture_finished: bool = False
    outbound_queue_high_water: int = Field(default=0, ge=0, le=320)
    packet_processing_ns_total: int = Field(default=0, ge=0)
    packet_processing_ns_max: int = Field(default=0, ge=0)
    shutdown_unprocessed_packets: int = Field(default=0, ge=0)
    last_error: str | None = Field(default=None, max_length=200)

    @field_validator("collector_counters", "flow_counters", "window_counters")
    @classmethod
    def bounded_stage_counters(cls, values, info):
        for name, value in values.items():
            if (
                not name.isascii()
                or not name.replace("_", "").isalnum()
                or len(name) > 64
            ):
                raise ValueError("Invalid stage-counter name")
            exit_code = (
                info.field_name == "collector_counters" and name == "process_exit_code"
            )
            if abs(value) > 2**63 - 1 or value < 0 and not exit_code:
                raise ValueError("Invalid stage-counter value")
        return values


class Batch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    health: NetworkHealth
    events: list[Observation] = Field(default_factory=list, max_length=64)


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    reviewer: str = Field(min_length=1, max_length=100)
    disposition: Literal[
        "needs_investigation", "benign_observation", "malicious_activity_supported"
    ]
    evidence: str = Field(min_length=10, max_length=2000)


def event_columns(event):
    kind = event["telemetry_type"]
    data = event["data"]
    source = destination = protocol = port = None
    candidate = False
    if kind == "host_socket":
        source = data["local_address"]
        destination = data["remote_address"]
        protocol = data["transport"].upper()
        port = data["remote_port"]
        candidate = (
            protocol == "TCP"
            and data["connection_state"] in ["SYN_SENT", "ESTABLISHED"]
            and destination is not None
        )
    elif kind in [
        "packet_metadata",
        "completed_flow",
        "active_flow",
        "signature_alert",
    ]:
        source = data.get("source")
        destination = data.get("destination")
        raw = data.get("protocol")
        protocol = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(
            raw, str(raw) if raw is not None else None
        )
        port = data.get("destination_port")
        if kind == "packet_metadata":
            bad = set(data.get("quality", [])) & {
                "fragmented",
                "truncated_transport_header",
                "malformed_header",
                "truncated_ip_header",
                "unsupported_ipv6_extension",
            }
            flags = data.get("tcp_flags")
            candidate = (
                not bad
                and raw == 6
                and flags is not None
                and bool(flags & 2)
                and not bool(flags & 16)
                and source is not None
                and destination is not None
            )
    return source, destination, protocol, port, bool(candidate)


def store_event(s, sid, event, *, identity_checked=False):
    """Caller holds the sensor's actual SQL write transaction."""
    if not identity_checked and s.scalar(
        select(NetworkEvent.id).where(
            NetworkEvent.sensor_id == sid,
            NetworkEvent.observation_id == event["observation_id"],
        )
    ):
        return False, 0.0
    source, destination, protocol, port, candidate = event_columns(event)
    row = NetworkEvent(
        sensor_id=sid,
        observation_id=event["observation_id"],
        interface=event["interface"],
        mode=event["provenance"]["mode"],
        telemetry_type=event["telemetry_type"],
        event_ns=event["event_time_ns"],
        source=source,
        destination=destination,
        protocol=protocol,
        destination_port=port,
        behavior_candidate=candidate,
        data=event,
    )
    s.add(row)
    s.flush()
    tick = time.perf_counter()
    enrich(s, row)
    return True, (time.perf_counter() - tick) * 1000


def mirror_socket(s, sensor, event):
    dt = datetime.fromisoformat(event["observed_at"].replace("Z", "+00:00")).astimezone(
        timezone.utc
    )
    delta = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
    ns = (delta.days * 86400 + delta.seconds) * 1000000000 + delta.microseconds * 1000
    record = {
        "observation_id": event["event_id"],
        "event_time_ns": ns,
        "interface": sensor.interface,
        "schema_version": "1.0",
        "telemetry_type": "host_socket",
        "provenance": {
            "provider": "host_socket_v1",
            "provider_version": "1",
            "source_id": sensor.id,
            "mode": "live",
            "visibility": [
                "Host socket snapshots only; short/transit connections may be invisible."
            ],
        },
        "quality": [],
        "data": {
            k: v for k, v in event.items() if k not in ["event_id", "observed_at"]
        },
    }
    store_event(s, sensor.id, record)


def enforce_retention(s):
    for model, limit, column in [
        (NetworkEvent, EVENT_LIMIT, NetworkEvent.id),
        (ObservedAsset, 10000, ObservedAsset.last_ns),
        (Relationship, 20000, Relationship.last_ns),
        (Detection, 10000, Detection.last_ns),
        (Incident, 10000, Incident.last_ns),
    ]:
        count = s.scalar(select(func.count()).select_from(model))
        excess = max(0, count - limit)
        if excess:
            s.execute(
                delete(model).where(
                    model.id.in_(select(model.id).order_by(column).limit(excess))
                )
            )


def install_network_api(app, S, authorized):
    from .representations import NativeDatasetDeclaration

    @app.get("/api/network/representations", dependencies=[Depends(authorized)])
    def representation_catalog():
        from .representations import catalog

        return catalog()

    @app.post(
        "/api/network/native-datasets/check-declaration",
        dependencies=[Depends(authorized)],
    )
    def check_native_declaration(body: NativeDatasetDeclaration):
        from .representations import readiness

        return readiness(body)

    @app.get("/api/network/coverage", dependencies=[Depends(authorized)])
    def detection_coverage(mode: Mode = "live"):
        from .coverage import report

        return report(S, mode)

    @app.get("/api/network/window-delivery/{sid}", dependencies=[Depends(authorized)])
    def window_delivery(
        sid: uuid.UUID, expected_windows: int = Query(ge=0, le=1000000)
    ):
        count = packets = partial = 0
        latencies = []
        with S() as s:
            for row in s.scalars(
                select(NetworkEvent)
                .where(
                    NetworkEvent.sensor_id == str(sid),
                    NetworkEvent.telemetry_type == "window_summary",
                )
                .execution_options(yield_per=128)
            ):
                d = row.data["data"]
                count += 1
                packets += d["packet_count"]
                partial += d["partial"]
                dt = datetime.fromisoformat(row.received_at.replace("Z", "+00:00"))
                epoch = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
                receipt = (
                    epoch.days * 86400 + epoch.seconds
                ) * 1000000000 + epoch.microseconds * 1000
                if not d["partial"]:
                    latencies.append((receipt - d["end_ns"]) / 1e6)
        latencies.sort()
        k = (len(latencies) - 1) * 0.95 if latencies else 0
        i = int(k)
        return {
            "retained_windows": count,
            "expected_exported_windows": expected_windows,
            "complete_delivery_of_exported_windows": count == expected_windows,
            "summarized_ip_packets": packets,
            "partial_windows": partial,
            "complete_window_end_to_receipt_p95_ms": (
                latencies[i]
                + (latencies[min(i + 1, len(latencies) - 1)] - latencies[i]) * (k - i)
                if latencies
                else None
            ),
            "negative_clock_differences": sum(v < 0 for v in latencies),
            "scope": "All retained windows of a dedicated sensor. Full-window boundary to server receipt includes lateness policy, collector and delivery. Not first-packet/attack/decision/browser latency. Same-host or synchronized clocks required; equality does not establish physical capture completeness.",
        }

    @app.get("/api/network/window-profile", dependencies=[Depends(authorized)])
    def window_profile():
        from autoshield.network.windows import contract

        return contract()

    @app.get("/api/network/native-profile", dependencies=[Depends(authorized)])
    def native_profile():
        from autoshield.network.native import contract

        return contract()

    @app.get("/api/network/detector-policy", dependencies=[Depends(authorized)])
    def detector_policy_evidence():
        from .network_intelligence import detector_policy

        return detector_policy()

    @app.get("/api/network/benchmark-contract", dependencies=[Depends(authorized)])
    def benchmark_contract():
        from .benchmark_contract import BenchmarkConfiguration

        return BenchmarkConfiguration.model_json_schema()

    @app.get("/api/network/native-mapping-status", dependencies=[Depends(authorized)])
    def native_mapping_status():
        from pathlib import Path
        import json

        root = Path(__file__).resolve().parents[3]
        report = root / "docs/platform/ctu_session_mapping.json"
        if not report.exists():
            return {"status": "no_mapping_audit", "training_permitted": False}
        data = json.loads(report.read_text(encoding="utf-8"))
        implementation = root / "tools/audit_ctu_native_session.py"
        multi = root / "docs/platform/native_dataset_manifest_v1.json"
        if multi.exists():
            manifest = json.loads(multi.read_text(encoding="utf-8"))
            model_report = root / "models/native/results.json"
            recorded_models = (
                json.loads(model_report.read_text(encoding="utf-8"))["results"]
                if model_report.exists()
                else []
            )
            from .native_search import approved_dataset
            try:
                approved_dataset()
                browser_available = True
            except (OSError, ValueError, KeyError):
                browser_available = False
            return {
                "status": "native_experiment_available_unqualified",
                "training_permitted": browser_available,
                "training_interface": "Server-allowlisted manifest in existing isolated-job laboratory; frozen CLI also available",
                "browser_native_training": browser_available,
                "profile": manifest["profile"],
                "protocol_sha256": manifest["protocol_sha256"],
                "partitions": manifest["partitions"],
                "experimental_models": len(recorded_models),
                "inference": "Registered version, explicit offline inference only; zero qualified live alerts",
                "scope": "Same-device disjoint-session subset experiment. No independent-network or live ML qualification.",
            }
        return {
            "status": "mapping_only_not_admitted",
            "training_permitted": False,
            "source_session": data["source_session"],
            "mapping": data["verified_membership"],
            "native16": data["native16"],
            "window12": data["window12"],
            "partition_decision": data["partition_decision"],
            "implementation_matches": implementation.exists()
            and hashlib.sha256(implementation.read_bytes()).hexdigest()
            == data["implementation_sha256"],
            "source_sha256": data["files"]["pcap"]["sha256"],
            "scope": "Saved audit evidence, not a registered training dataset or live qualification",
        }

    @app.get(
        "/api/network/native-features/{observation_id}",
        dependencies=[Depends(authorized)],
    )
    def native_features(observation_id: uuid.UUID, sensor_id: uuid.UUID):
        from autoshield.network.native import contract, transform

        with S() as s:
            row = s.scalar(
                select(NetworkEvent).where(
                    NetworkEvent.sensor_id == str(sensor_id),
                    NetworkEvent.observation_id == str(observation_id),
                )
            )
            if row is None:
                raise HTTPException(404, "Unknown retained sensor observation")
            if row.telemetry_type not in ("completed_flow", "active_flow"):
                raise HTTPException(
                    422, "Native features require an actual exported flow"
                )
            try:
                features = transform(row.data["data"])
                reason = None
            except ValueError as exc:
                features = None
                reason = str(exc)
            return {
                "mode": row.mode,
                "schema": contract(),
                "features": features,
                "ineligible_reason": reason,
                "ml_inference_performed": False,
                "qualification": "Experimental feature derivation only; source/extractor configuration and model still require qualification",
            }

    @app.get("/api/network/feature-compatibility", dependencies=[Depends(authorized)])
    def feature_compatibility():
        return compatibility_matrix()

    @app.get("/api/network/capabilities", dependencies=[Depends(authorized)])
    def capabilities():
        return {
            "telemetry_schema_version": "1.0",
            "capture": capture_inventory(),
            "providers": provider_status(),
            "modes": ["live", "offline_pcap", "reference_fixture"],
            "historical_ml_inference_permitted": False,
            "observation_types": [
                "host_socket",
                "packet_metadata",
                "completed_flow",
                "active_flow",
                "signature_alert",
                "behavioral_observation",
                "sensor_health",
                "window_summary",
            ],
            "visibility": "Agent-declared capture provenance is not device attestation. No current historical exporter equivalence or live IDS qualification.",
        }

    @app.post(
        "/api/network-sensors", status_code=201, dependencies=[Depends(authorized)]
    )
    def enroll(body: Enroll):
        if body.provider == "native_pcap_v1" and body.mode == "live":
            raise HTTPException(
                422,
                "Native file reader is offline only; use the authorized TShark provider for live packet metadata",
            )
        sid = str(uuid.uuid4())
        token = secrets.token_urlsafe(32)
        with S.begin() as s:
            if s.scalar(select(func.count()).select_from(Sensor)) >= 32:
                raise HTTPException(409, "Enrollment limit reached")
            s.add(
                Sensor(
                    id=sid,
                    name=body.name,
                    adapter=body.provider,
                    interface=body.interface,
                    token_sha256=hashlib.sha256(token.encode()).hexdigest(),
                )
            )
            s.flush()
            s.add(SensorSource(sensor_id=sid, mode=body.mode, provider=body.provider))
            s.add(
                Audit(
                    kind="network_sensor_enrolled",
                    detail={
                        "sensor_id": sid,
                        "provider": body.provider,
                        "mode": body.mode,
                    },
                )
            )
        return {
            "id": sid,
            "sensor_token": token,
            "mode": body.mode,
            "provider": body.provider,
            "notice": "Shown once. Enrollment does not start a capture or grant model compatibility.",
        }

    @app.post("/api/sensors/{sid}/network-events")
    def ingest(sid: str, body: Batch, x_sensor_token: str = Header(default="")):
        start = time.perf_counter()
        accepted = duplicate = 0
        detection_ms = 0.0
        with S.begin() as s:
            sensor = s.get(Sensor, sid)
            spec = s.get(SensorSource, sid)
            if (
                sensor is None
                or spec is None
                or not sensor.enabled
                or not secrets.compare_digest(
                    hashlib.sha256(x_sensor_token.encode()).hexdigest(),
                    sensor.token_sha256,
                )
            ):
                raise HTTPException(401, "Network sensor authentication required")
            sensor.last_heartbeat = datetime.now(timezone.utc).isoformat()
            sensor.health = body.health.model_dump(mode="json")
            s.flush()
            # One bounded lookup per <=64-event authenticated transaction.
            # The write lock is already held; accepted in-batch identities are
            # added immediately. Detector order and per-event flushes remain.
            import os
            batch_dedup = os.getenv("AUTOSHIELD_BATCH_DEDUP", "1") == "1"
            known = set(s.scalars(select(NetworkEvent.observation_id).where(
                NetworkEvent.sensor_id == sid,
                NetworkEvent.observation_id.in_([str(e.observation_id) for e in body.events])
            ))) if batch_dedup and body.events else set()
            shadow_slots = 0
            for item in body.events:
                data = item.model_dump(mode="json")
                allowed = {spec.provider, "sensor_health_v1"}
                if spec.provider in ["native_pcap_v1", "tshark_fields_v1"]:
                    allowed.add("autoshield_flow_v1")
                    allowed.add("autoshield_window_v1")
                if (
                    data["provenance"]["mode"] != spec.mode
                    or data["interface"] != sensor.interface
                    or data["provenance"]["provider"] not in allowed
                ):
                    raise HTTPException(
                        422, "Source mode/interface/provider does not match enrollment"
                    )
                if (
                    data["telemetry_type"] == "signature_alert"
                    and spec.provider != "suricata_eve_v1"
                ):
                    raise HTTPException(
                        422, "Signature alerts require the external signature source"
                    )
                kind = data["telemetry_type"]
                provider = data["provenance"]["provider"]
                if kind == "packet_metadata" and (
                    spec.provider not in ["native_pcap_v1", "tshark_fields_v1"]
                    or provider != spec.provider
                ):
                    raise HTTPException(422, "Packet metadata provider mismatch")
                if kind in ["completed_flow", "active_flow"] and (
                    spec.provider not in ["native_pcap_v1", "tshark_fields_v1"]
                    or provider != "autoshield_flow_v1"
                ):
                    raise HTTPException(422, "Flow extractor provider mismatch")
                if kind == "sensor_health" and provider != "sensor_health_v1":
                    raise HTTPException(422, "Health provider mismatch")
                if kind == "window_summary" and (
                    provider != "autoshield_window_v1"
                    or spec.provider not in ["native_pcap_v1", "tshark_fields_v1"]
                ):
                    raise HTTPException(422, "Window provider mismatch")
                if data["telemetry_type"] in ["host_socket", "behavioral_observation"]:
                    raise HTTPException(
                        422,
                        "This source cannot assert host sockets or server-generated behavioral findings",
                    )
                if batch_dedup and data["observation_id"] in known:
                    duplicate += 1
                    continue
                ok, ms = store_event(s, sid, data, identity_checked=batch_dedup)
                if ok:
                    known.add(data["observation_id"])
                if ok and data["telemetry_type"] in ("completed_flow", "active_flow"):
                    app.state.shadow_process(s, sid, data, shadow_slots)
                    shadow_slots += 1
                accepted += int(ok)
                duplicate += int(not ok)
                detection_ms += ms
            enforce_retention(s)
        wall = (time.perf_counter() - start) * 1000
        return {
            "accepted": accepted,
            "duplicates": duplicate,
            "server_processing_ms": wall,
            "detection_and_asset_ms": detection_ms,
            "persistence_and_other_ms": max(0, wall - detection_ms),
            "scope": "Server total and instrumented detector/asset stage; residual includes validation/auth/SQL/commit, not pure transport.",
            "ml_inference_performed": False,
        }

    @app.get("/api/network/observations", dependencies=[Depends(authorized)])
    def observations(mode: Mode = "live", limit: int = Query(100, ge=1, le=500)):
        with S() as s:
            return [
                asdict(x)
                for x in s.scalars(
                    select(NetworkEvent)
                    .where(NetworkEvent.mode == mode)
                    .order_by(NetworkEvent.id.desc())
                    .limit(limit)
                )
            ]

    @app.get("/api/network/summary", dependencies=[Depends(authorized)])
    def summary(mode: Mode = "live"):
        with S() as s:
            counts = dict(
                s.execute(
                    select(NetworkEvent.telemetry_type, func.count())
                    .where(NetworkEvent.mode == mode)
                    .group_by(NetworkEvent.telemetry_type)
                ).all()
            )
            protocols = dict(
                s.execute(
                    select(NetworkEvent.protocol, func.count())
                    .where(
                        NetworkEvent.mode == mode, NetworkEvent.protocol.is_not(None)
                    )
                    .group_by(NetworkEvent.protocol)
                ).all()
            )
            cutoff = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
            recent = s.scalar(
                select(func.count())
                .select_from(NetworkEvent)
                .where(NetworkEvent.mode == mode, NetworkEvent.received_at >= cutoff)
            )
            return {
                "mode": mode,
                "retained_observation_counts": counts,
                "protocol_observation_counts": protocols,
                "receipts_per_second_last_60s": recent / 60,
                "rate_unit": "Server receipts per second over the last 60 seconds, not packet capture rate; includes aggregate flow records.",
                "assets_retained": s.scalar(
                    select(func.count())
                    .select_from(ObservedAsset)
                    .where(ObservedAsset.mode == mode)
                ),
                "detections_retained": s.scalar(
                    select(func.count())
                    .select_from(Detection)
                    .where(Detection.mode == mode)
                ),
                "incidents_retained": s.scalar(
                    select(func.count())
                    .select_from(Incident)
                    .where(Incident.mode == mode)
                ),
                "network_safety_verdict": None,
                "kernel_packet_drops": None,
            }

    @app.get("/api/network/detections", dependencies=[Depends(authorized)])
    def detections(mode: Mode = "live"):
        with S() as s:
            return [
                asdict(x)
                for x in s.scalars(
                    select(Detection)
                    .where(Detection.mode == mode)
                    .order_by(Detection.last_ns.desc())
                    .limit(100)
                )
            ]

    @app.get("/api/network/assets", dependencies=[Depends(authorized)])
    def assets(mode: Mode = "live"):
        with S() as s:
            return {
                "assets": [
                    asdict(x)
                    for x in s.scalars(
                        select(ObservedAsset)
                        .where(ObservedAsset.mode == mode)
                        .order_by(ObservedAsset.last_ns.desc())
                        .limit(100)
                    )
                ],
                "relationships": [
                    asdict(x)
                    for x in s.scalars(
                        select(Relationship)
                        .where(Relationship.mode == mode)
                        .order_by(Relationship.last_ns.desc())
                        .limit(100)
                    )
                ],
            }

    @app.get("/api/network/incidents", dependencies=[Depends(authorized)])
    def incidents(mode: Mode = "live"):
        with S() as s:
            return [
                asdict(x)
                for x in s.scalars(
                    select(Incident)
                    .where(Incident.mode == mode)
                    .order_by(Incident.last_ns.desc())
                    .limit(100)
                )
            ]

    @app.get("/api/network/incidents/{iid}", dependencies=[Depends(authorized)])
    def incident_detail(iid: str):
        with S() as s:
            row = s.get(Incident, iid)
            if row is None:
                raise HTTPException(404, "Unknown incident")
            findings = list(
                s.scalars(select(Detection).where(Detection.id.in_(row.detection_ids)))
            )
            ids = {i for f in findings for i in f.evidence["supporting_observations"]}
            evidence = list(
                s.scalars(
                    select(NetworkEvent).where(
                        NetworkEvent.sensor_id == row.sensor_id,
                        NetworkEvent.observation_id.in_(ids),
                    )
                )
            )
            return {
                "incident": asdict(row),
                "detections": [asdict(x) for x in findings],
                "supporting_observations": [asdict(x) for x in evidence],
                "missing_retained_observation_ids": sorted(
                    ids - {x.observation_id for x in evidence}
                ),
            }

    @app.post("/api/network/incidents/{iid}/review", dependencies=[Depends(authorized)])
    def review(iid: str, body: Review):
        with S.begin() as s:
            row = s.get(Incident, iid)
            if row is None:
                raise HTTPException(404, "Unknown incident")
            row.review = {
                **body.model_dump(),
                "recorded_at": datetime.now(timezone.utc).isoformat(),
                "status": "operator assertion; not an automatic ground-truth training label",
            }
            s.add(
                Audit(
                    kind="incident_reviewed",
                    detail={"incident_id": iid, "disposition": body.disposition},
                )
            )
            return asdict(row)
