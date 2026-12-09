"""Dependency-light packet/flow envelopes shared by edge and server."""


def wrap_packet(packet, interface, source_id, mode, provider="native_pcap_v1"):
    return {
        "observation_id": packet.event_id,
        "event_time_ns": packet.time_ns,
        "interface": interface,
        "schema_version": "1.0",
        "telemetry_type": "packet_metadata",
        "provenance": {
            "provider": provider,
            "provider_version": "1",
            "source_id": source_id,
            "mode": mode,
            "visibility": [
                "Observed IP headers only; capture completeness and checksums unverified."
            ],
        },
        "quality": list(packet.quality),
        "data": packet.metadata(),
    }


def wrap_flow(flow, interface, source_id, mode):
    return {
        "observation_id": flow["flow_id"],
        "event_time_ns": flow["last_ns"],
        "interface": interface,
        "schema_version": "1.0",
        "telemetry_type": "active_flow" if flow["partial"] else "completed_flow",
        "provenance": {
            "provider": "autoshield_flow_v1",
            "provider_version": "1",
            "source_id": source_id,
            "mode": mode,
            "visibility": [
                "First-observed direction; no IP reassembly or verified historical exporter equivalence."
            ],
        },
        "quality": flow["quality"],
        "data": flow,
    }
