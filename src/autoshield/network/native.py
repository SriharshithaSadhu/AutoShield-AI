"""Native16 v1: deterministic, identifier-free completed-flow representation.

Shared by offline preparation and future inference. No detector is qualified.
"""

import hashlib, json, math

LOG_FIELDS = (
    "duration_ns",
    "forward_packets",
    "backward_packets",
    "forward_l3_bytes",
    "backward_l3_bytes",
    "minimum_l3_bytes",
    "maximum_l3_bytes",
)
FEATURES = (
    tuple("is_" + p for p in ("tcp", "udp"))
    + tuple("log1p_" + f.replace("duration_ns", "duration_ms") for f in LOG_FIELDS)
    + tuple("has_" + f for f in ("fin", "syn", "rst", "ack"))
    + ("reverse_packet_fraction", "reverse_byte_fraction", "log1p_mean_l3_bytes")
)


def contract():
    spec = {
        "profile": "autoshield_native16_v1",
        "schema_version": "1.0",
        "extractor_version": "autoshield_flow_v1",
        "feature_ids": list(FEATURES),
        "protocols": [6, 17],
        "prediction_unit": "completed bidirectional flow segment",
        "direction": "first observed packet, never endpoint identity or assumed client role",
        "flow_identity": "unordered endpoint/port pair plus protocol, sensor and interface scope",
        "timeouts": {
            "idle_s": 30,
            "active_s": 120,
            "reorder_s": 2,
            "fin_grace_s": 2,
            "max_flows": 1024,
        },
        "preprocessing": "float64; log1p of nonnegative counters and duration in ms; protocol indicators; OR flags; reverse packet/byte fractions and mean IP length; no learned scaling",
        "units": {
            "duration": "milliseconds before log1p",
            "packet_counts": "packets before log1p",
            "byte_counts": "declared IP length including IP headers before log1p",
            "flags": "binary presence, OR across directions",
            "fraction": "dimensionless",
        },
        "missingness": "Reject missing/invalid required inputs; never zero-impute missing packet accounting",
        "admission": "Completed, unflagged flow exports only; partial/quality-flagged records retained as ineligible; never silently assign labels",
        "metadata_not_features": [
            "flow_id",
            "source",
            "destination",
            "source_port",
            "destination_port",
            "first_ns",
            "last_ns",
            "source_identity",
            "capture_identity",
            "termination",
            "label",
        ],
        "icmp_limit": "ICMP telemetry available but excluded from Native16 v1; grouping lacks echo identifiers",
        "resource_scope": "16 float64 values (128 raw bytes) per eligible feature row; bounded FlowEngine state, Python/container overhead additional and hardware dependent",
        "qualification": "No trained native model or live inference qualification",
    }
    spec["schema_sha256"] = hashlib.sha256(
        json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return spec


def transform(flow):
    if (
        flow.get("exporter") != "autoshield_flow_v1"
        or flow.get("direction") != "first_observed_packet"
    ):
        raise ValueError("Wrong native exporter/direction")
    if flow.get("partial") is not False:
        raise ValueError("Native16 v1 requires completed segments")
    if flow.get("quality"):
        raise ValueError("Quality-flagged segment requires separate review")
    if flow.get("protocol") not in (6, 17):
        raise ValueError("Unsupported native protocol")
    values = [flow.get(f) for f in LOG_FIELDS]
    if any(type(v) is not int or not 0 <= v <= 9223372036854775807 for v in values):
        raise ValueError("Required nonnegative integer accounting missing")
    forward, backward = flow["forward_packets"], flow["backward_packets"]
    if (
        forward + backward <= 0
        or flow["duration_ns"] != flow["last_ns"] - flow["first_ns"]
    ):
        raise ValueError("Inconsistent native accounting")
    if any(
        type(flow.get(f)) is not int or not 0 <= flow[f] <= 511
        for f in ["forward_tcp_flags", "backward_tcp_flags"]
    ):
        raise ValueError("Invalid native TCP flags")
    flags = flow["forward_tcp_flags"] | flow["backward_tcp_flags"]
    row = [float(flow["protocol"] == p) for p in (6, 17)]
    row += [
        math.log1p(v / 1e6 if f == "duration_ns" else v)
        for f, v in zip(LOG_FIELDS, values)
    ]
    row += [float(bool(flags & mask)) for mask in (1, 2, 4, 16)]
    total_bytes = flow["forward_l3_bytes"] + flow["backward_l3_bytes"]
    row += [
        backward / (forward + backward),
        flow["backward_l3_bytes"] / total_bytes if total_bytes else 0.0,
        math.log1p(total_bytes / (forward + backward)),
    ]
    assert len(row) == 16
    return row
