"""Allowlisted Suricata EVE alert adapter; no payload, rule engine or label oracle."""

import datetime, hashlib, json, uuid, re
from .events import SignatureObservation


def parse_eve_alert(line, interface, source_id, mode="reference_fixture"):
    if len(line) > 65536:
        raise ValueError("EVE line exceeds limit")
    data = json.loads(line)
    if data.get("event_type") != "alert":
        return None
    alert = data["alert"]
    stamp = re.sub(
        r"([+-]\d{2})(\d{2})$", r"\1:\2", data["timestamp"].replace("Z", "+00:00")
    )
    timestamp = datetime.datetime.fromisoformat(stamp)
    if timestamp.tzinfo is None:
        raise ValueError("EVE timestamp must include timezone")
    ns = int(timestamp.timestamp()) * 1000000000 + timestamp.microsecond * 1000
    identity = str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            source_id + ":" + hashlib.sha256(line.encode()).hexdigest(),
        )
    )
    protocol = data.get("proto", "OTHER")
    protocol = protocol if protocol in ["TCP", "UDP", "ICMP", "ICMPv6"] else "OTHER"
    result = {
        "observation_id": identity,
        "event_time_ns": ns,
        "interface": interface,
        "telemetry_type": "signature_alert",
        "provenance": {
            "provider": "suricata_eve_v1",
            "provider_version": "EVE JSON documented alert schema",
            "source_id": source_id,
            "mode": mode,
            "visibility": ["External signature match; not a verified attack label."],
        },
        "data": {
            "source": data["src_ip"],
            "destination": data["dest_ip"],
            "source_port": data.get("src_port"),
            "destination_port": data.get("dest_port"),
            "protocol": protocol,
            "signature_id": alert["signature_id"],
            "generator_id": alert.get("gid", 1),
            "revision": alert.get("rev", 0),
            "message": alert["signature"],
            "category": alert.get("category", "Unspecified"),
            "severity": alert["severity"],
            "action": alert.get("action", "unknown"),
            "external_flow_id": str(data["flow_id"]) if "flow_id" in data else None,
        },
    }
    return SignatureObservation.model_validate(result).model_dump(mode="json")
