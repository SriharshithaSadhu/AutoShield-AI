"""Transparent passive assets, heuristic findings and deterministic correlation."""

from typing import Protocol
from sqlalchemy import select
import uuid, time, os, json, hashlib
from .store import NetworkEvent, Detection, Incident, ObservedAsset, Relationship


def identity(text):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, text))


def detector_policy():
    policy = {
        "id": "autoshield_detection_policy_v1",
        "fanout_threshold": 20,
        "fanout_history_seconds": 60,
        "window_syn_without_ack_threshold_per_s": int(
            os.getenv("AUTOSHIELD_WINDOW_ATTEMPT_THRESHOLD", "50")
        ),
        "informational": "Unverified heuristic observation; not an attack",
        "operational_warning": "Monitoring resource condition; not a security verdict",
        "signature": "External rule match; not analyst confirmation",
        "automatic_grouping": "Evidence grouping only; requires analyst evidence for confirmation",
        "qualified_ml": "Unavailable until model/profile qualification",
    }
    policy["sha256"] = hashlib.sha256(
        json.dumps(policy, sort_keys=True).encode()
    ).hexdigest()
    return policy


class DetectionProvider(Protocol):
    detector_id: str
    version: str

    def inspect(self, session, event: NetworkEvent) -> dict | None: ...


class RemoteFanout:
    detector_id = "remote_ip_fanout"
    version = "1"
    threshold = 20
    window_ns = 60_000_000_000

    def inspect(self, s, event):
        if not event.behavior_candidate or event.source is None:
            return None
        rows = list(
            s.scalars(
                select(NetworkEvent)
                .where(
                    NetworkEvent.sensor_id == event.sensor_id,
                    NetworkEvent.interface == event.interface,
                    NetworkEvent.mode == event.mode,
                    NetworkEvent.telemetry_type == event.telemetry_type,
                    NetworkEvent.source == event.source,
                    NetworkEvent.behavior_candidate.is_(True),
                    NetworkEvent.event_ns >= event.event_ns - self.window_ns,
                    NetworkEvent.event_ns <= event.event_ns,
                )
                .order_by(NetworkEvent.event_ns.desc())
                .limit(2049)
            )
        )
        peers = {}
        capped = len(rows) > 2048
        for row in rows[:2048]:
            if row.destination is not None:
                peers.setdefault(row.destination, row.observation_id)
        if len(peers) < self.threshold:
            return None
        return {
            "detector_id": self.detector_id,
            "detector_version": self.version,
            "evidence_source": event.telemetry_type,
            "category": "observed_remote_ip_fanout",
            "severity": "informational",
            "severity_semantics": "Investigation cue, not a calibrated risk or confirmed attack",
            "supporting_observations": list(peers.values())[:32],
            "sensor_id": event.sensor_id,
            "timestamp_ns": event.event_ns,
            "qualification": "experimental_heuristic",
            "verification_status": "unverified",
            "explanation": f"At least {len(peers)} distinct remote IPs in retained causal observations within 60 seconds; threshold {self.threshold}. Shared services and benign parallel activity can trigger this.",
            "observed_distinct_peer_lower_bound": len(peers),
            "history_sample_capped": capped,
            "ground_truth_label": None,
        }


class SuricataSignature:
    detector_id = "suricata_eve"
    version = "1"

    def inspect(self, s, event):
        if event.telemetry_type != "signature_alert":
            return None
        d = event.data["data"]
        return {
            "detector_id": self.detector_id,
            "detector_version": self.version,
            "evidence_source": "suricata_eve_json",
            "category": "signature_"
            + str(d["generator_id"])
            + "_"
            + str(d["signature_id"]),
            "severity": "suricata_priority_" + str(d["severity"]),
            "severity_semantics": "External signature priority, not attack probability",
            "supporting_observations": [event.observation_id],
            "sensor_id": event.sensor_id,
            "timestamp_ns": event.event_ns,
            "qualification": "external_signature_evidence",
            "verification_status": "unverified",
            "explanation": d["message"],
            "signature": d,
            "ground_truth_label": None,
        }


class WindowAttemptBurst:
    detector_id = "window_connection_attempt_burst"
    version = "1"

    def inspect(self, s, event):
        if event.telemetry_type != "window_summary":
            return None
        d = event.data["data"]
        if d["partial"]:
            return None
        threshold = int(os.getenv("AUTOSHIELD_WINDOW_ATTEMPT_THRESHOLD", "50"))
        if not 1 <= threshold <= 100000:
            raise ValueError("Invalid operator window threshold")
        rate = d["syn_without_ack"] / (d["span_ns"] / 1e9)
        if rate < threshold:
            return None
        return {
            "detector_id": self.detector_id,
            "detector_version": self.version,
            "evidence_source": "window_summary",
            "category": "observed_connection_attempt_burst",
            "severity": "informational",
            "severity_semantics": "Unverified rate heuristic, not maliciousness or calibrated probability",
            "supporting_observations": [event.observation_id]
            + d["supporting_packet_ids"],
            "sensor_id": event.sensor_id,
            "timestamp_ns": event.event_ns,
            "qualification": "experimental_heuristic",
            "verification_status": "unverified",
            "scope": "sensor_interface_global",
            "threshold_syn_without_ack_per_s": threshold,
            "observed_syn_without_ack_per_s": rate,
            "explanation": f'Observed {d["syn_without_ack"]} TCP SYN-without-ACK packets in {d["span_ns"]/1e9:g}s, threshold {threshold}/s. These are attempt indicators, not unique connections. Legitimate parallel activity can trigger this.',
            "quality_packets": d["quality_packets"],
            "unknown_tcp_flags": d["unknown_tcp_flags"],
            "ground_truth_label": None,
        }


class WindowFlowPressure:
    detector_id = "window_flow_state_pressure"
    version = "1"

    def inspect(self, s, event):
        if (
            event.telemetry_type != "window_summary"
            or event.data["data"]["flow_evictions"] == 0
        ):
            return None
        d = event.data["data"]
        return {
            "detector_id": self.detector_id,
            "detector_version": self.version,
            "evidence_source": "window_summary",
            "category": "operational_flow_state_pressure",
            "severity": "operational_warning",
            "severity_semantics": "Monitoring degradation, not a security classification",
            "supporting_observations": [event.observation_id]
            + d["supporting_packet_ids"],
            "sensor_id": event.sensor_id,
            "timestamp_ns": event.event_ns,
            "qualification": "operational_condition",
            "verification_status": "observed_counter_not_attack_label",
            "scope": "sensor_interface_global",
            "explanation": f'Flow state capacity caused {d["flow_evictions"]} evictions in this observed window; {d["new_flow_segments"]} new flow segments. Completed-flow coverage is degraded; this does not imply malicious traffic.',
            "window_partial": d["partial"],
            "ground_truth_label": None,
        }


PROVIDERS = (
    RemoteFanout(),
    SuricataSignature(),
    WindowAttemptBurst(),
    WindowFlowPressure(),
)


def provider_status():
    return [
        dict(
            id="window_connection_attempt_burst",
            version="1",
            available=True,
            status="experimental heuristic; complete windows only",
            threshold_syn_without_ack_per_s=int(
                os.getenv("AUTOSHIELD_WINDOW_ATTEMPT_THRESHOLD", "50")
            ),
        ),
        dict(
            id="window_flow_state_pressure",
            version="1",
            available=True,
            status="operational warning, not security classification",
        ),
        dict(
            id="remote_ip_fanout",
            version="1",
            available=True,
            status="experimental heuristic",
            threshold=20,
            window_seconds=60,
            scope="Distinct remote IPs from eligible socket states or observed TCP SYN packets; source kinds remain separate.",
        ),
        dict(
            id="suricata_eve",
            version="1",
            available=True,
            status="ingestion adapter only; local Suricata execution unverified",
        ),
        dict(
            id="qualified_ml",
            available=False,
            status="No verified live exporter/model equivalence or qualification",
        ),
        dict(
            id="shadow_ml",
            available=False,
            status="Disabled until a compatible input contract exists",
        ),
        dict(id="anomaly", available=False, status="Not implemented"),
    ]


def enrich(s, event):
    # SQLAlchemy's identity map uses weak references. Keep a bounded set of
    # enriched entities alive within this transaction to avoid re-querying the
    # same endpoint/relation for every packet. No cross-request cache.
    entities = (
        s.info.setdefault("enrichment_entities", {})
        if os.getenv("AUTOSHIELD_BATCH_ENTITY_CACHE", "1") != "0"
        else {}
    )
    for address in {event.source, event.destination} - {None}:
        key = identity(
            f"asset:{event.sensor_id}:{event.interface}:{event.mode}:{address}"
        )
        asset = entities.get((ObservedAsset, key)) or s.get(ObservedAsset, key)
        if asset is None:
            asset = ObservedAsset(
                id=key,
                sensor_id=event.sensor_id,
                interface=event.interface,
                mode=event.mode,
                address=address,
                first_ns=event.event_ns,
                last_ns=event.event_ns,
                count=0,
                evidence={},
            )
            s.add(asset)
        if len(entities) < 192:
            entities[(ObservedAsset, key)] = asset
        asset.first_ns = min(asset.first_ns, event.event_ns)
        asset.last_ns = max(asset.last_ns, event.event_ns)
        asset.count += 1
        evidence = asset.evidence or {}
        protocols = set(evidence.get("observed_protocols", []))
        protocols.add(event.protocol or "unknown")
        ports = set(evidence.get("observed_transport_ports", []))
        if address == event.destination and event.destination_port is not None:
            ports.add(f"{event.protocol}/{event.destination_port}")
        counts = dict(evidence.get("observation_types", {}))
        counts[event.telemetry_type] = counts.get(event.telemetry_type, 0) + 1
        asset.evidence = {
            "identity_status": "observed endpoint, not verified device identity",
            "observed_protocols": sorted(protocols)[:256],
            "observed_transport_ports": sorted(ports)[:64],
            "port_set_capped": len(ports) > 64
            or evidence.get("port_set_capped", False),
            "observation_types": counts,
            "last_supporting_observation": event.observation_id,
            "service_semantics": "Transport port observed; application service, OS, owner and device type are not inferred.",
        }
    if event.source and event.destination:
        key = identity(
            f"relation:{event.sensor_id}:{event.interface}:{event.mode}:{event.source}:{event.destination}:{event.protocol}:{event.destination_port}"
        )
        relation = entities.get((Relationship, key)) or s.get(Relationship, key)
        if relation is None:
            relation = Relationship(
                id=key,
                sensor_id=event.sensor_id,
                mode=event.mode,
                source=event.source,
                destination=event.destination,
                last_ns=event.event_ns,
                count=0,
                evidence={},
            )
            s.add(relation)
        if len(entities) < 192:
            entities[(Relationship, key)] = relation
        relation.last_ns = max(relation.last_ns, event.event_ns)
        relation.count += 1
        relation.evidence = {
            "interface": event.interface,
            "protocol": event.protocol,
            "destination_port": event.destination_port,
            "last_supporting_observation": event.observation_id,
            "count_unit": "supporting observations, not unique connections",
        }
    s.flush()
    for provider in PROVIDERS:
        finding = provider.inspect(s, event)
        if finding is None:
            continue
        policy = detector_policy()
        finding["policy_id"] = policy["id"]
        finding["policy_sha256"] = policy["sha256"]
        finding["finding_class"] = (
            "operational_resource_warning"
            if finding["qualification"] == "operational_condition"
            else (
                "signature_finding"
                if event.telemetry_type == "signature_alert"
                else "informational_network_observation"
            )
        )
        finding["incident_semantics"] = policy["automatic_grouping"]
        finding["first_decision_time_ns"] = time.time_ns()
        finding["first_event_time_reference"] = (
            (
                "window_last_observed_packet"
                if event.data["data"]["partial"]
                else "window_end"
            )
            if event.telemetry_type == "window_summary"
            else (
                "packet_capture_time"
                if event.telemetry_type == "packet_metadata"
                else "external_or_socket_observation_time"
            )
        )
        finding["decision_time_scope"] = (
            "Server wall clock after provider decision, before transaction commit; not alert delivery time"
        )
        # Same source/kind/category within the preceding minute updates a
        # finding instead of producing an alert for every subsequent packet.
        previous = s.scalar(
            select(Detection)
            .where(
                Detection.sensor_id == event.sensor_id,
                Detection.interface == event.interface,
                Detection.mode == event.mode,
                Detection.provider == provider.detector_id,
                Detection.source_kind == event.telemetry_type,
                Detection.source == (event.source or "unknown"),
                Detection.category == finding["category"],
                Detection.last_ns >= event.event_ns - 60_000_000_000,
                Detection.last_ns <= event.event_ns,
            )
            .order_by(Detection.last_ns.desc())
            .limit(1)
        )
        if previous is not None:
            previous.last_ns = max(previous.last_ns, event.event_ns)
            previous.evidence = {
                **finding,
                "first_decision_time_ns": previous.evidence.get(
                    "first_decision_time_ns", finding["first_decision_time_ns"]
                ),
                "first_event_time_reference": previous.evidence.get(
                    "first_event_time_reference", finding["first_event_time_reference"]
                ),
                "supporting_observations": list(
                    dict.fromkeys(
                        previous.evidence.get("supporting_observations", [])
                        + finding["supporting_observations"]
                    )
                )[-32:],
                "repeated_supporting_events": previous.evidence.get(
                    "repeated_supporting_events", 1
                )
                + 1,
            }
            key = identity(
                f'incident:{event.sensor_id}:{event.interface}:{event.mode}:{event.source}:{finding["category"]}:{previous.first_ns//300_000_000_000}'
            )
            incident = s.get(Incident, key)
            if incident is not None:
                incident.last_ns = max(incident.last_ns, event.event_ns)
            continue
        detection = Detection(
            id=identity(
                "detection:"
                + event.sensor_id
                + ":"
                + event.observation_id
                + ":"
                + provider.detector_id
            ),
            sensor_id=event.sensor_id,
            interface=event.interface,
            mode=event.mode,
            provider=provider.detector_id,
            source_kind=event.telemetry_type,
            category=finding["category"],
            source=event.source or "unknown",
            first_ns=event.event_ns,
            last_ns=event.event_ns,
            evidence=finding,
        )
        s.add(detection)
        key = identity(
            f'incident:{event.sensor_id}:{event.interface}:{event.mode}:{event.source}:{finding["category"]}:{event.event_ns//300_000_000_000}'
        )
        incident = s.get(Incident, key)
        if incident is None:
            incident = Incident(
                id=key,
                sensor_id=event.sensor_id,
                mode=event.mode,
                category=finding["category"],
                source=event.source or "unknown",
                first_ns=event.event_ns,
                last_ns=event.event_ns,
                detection_ids=[],
                review={},
            )
            s.add(incident)
        incident.last_ns = max(incident.last_ns, event.event_ns)
        incident.detection_ids = list(
            dict.fromkeys(incident.detection_ids + [detection.id])
        )[-64:]
