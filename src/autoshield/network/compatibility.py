"""Explicit exporter semantics; field count is never a compatibility test."""


def compatibility_matrix():
    matrix = {
        "schema_version": "1.0",
        "provider": "autoshield_flow_v1",
        "historical_ml_inference_permitted": False,
        "reference_validation": "Constructed packet tests only; no raw historical PCAP equivalence established.",
        "fields": [
            {
                "field": "duration_ns",
                "definition": "Last minus first observed packet timestamp",
                "cse": "unit conversion possible; exporter termination equivalence unverified",
                "nf": "unit conversion possible; exporter termination equivalence unverified",
            },
            {
                "field": "forward_packets/backward_packets",
                "definition": "All observed packets; direction fixed by first observed packet",
                "cse": "direction and retransmission policy unverified",
                "nf": "direction and retransmission policy unverified",
            },
            {
                "field": "forward_l3_bytes/backward_l3_bytes",
                "definition": "Sum of declared IP lengths, including IP headers",
                "cse": "incompatible until historical byte-accounting definition verified",
                "nf": "unverified byte-accounting definition",
            },
            {
                "field": "forward_transport_payload_bytes/backward_transport_payload_bytes",
                "definition": "Declared transport payload lengths; null if any header unavailable",
                "cse": "not mapped: reassembly and retransmission policy unverified",
                "nf": "not mapped: byte-accounting equivalence unverified",
            },
            {
                "field": "minimum_l3_bytes/maximum_l3_bytes",
                "definition": "Observed IP packet lengths",
                "cse": "not mapped",
                "nf": "shortest/longest packet accounting unverified",
            },
            {
                "field": "forward_tcp_flags/backward_tcp_flags",
                "definition": "Bitwise OR of observed TCP flags by direction",
                "cse": "not mapped",
                "nf": "flag schema equivalence unverified",
            },
            {
                "field": "retransmitted_packets",
                "definition": "Unavailable; null, never zero-imputed",
                "cse": "not mapped",
                "nf": "missing required input for flow14",
            },
        ],
        "socket_table": "Incompatible: no packet accounting or completed flow statistics.",
        "policy": "No inference bridge until feature order, units, direction, timeout, missingness and byte-accounting pass paired raw-capture reference validation.",
    }

    for field in matrix["fields"]:
        field["status"] = (
            "unsupported"
            if field["field"] == "retransmitted_packets"
            else "schema_compatible_semantically_unverified"
        )
    matrix["historical_profiles"] = {
        "cse6": {
            "status": "semantically_unverified",
            "missing_verification": [
                "byte accounting",
                "direction",
                "timeouts",
                "paired capture extraction",
            ],
        },
        "nf_flow14": {
            "status": "partially_observable",
            "missing_features": ["retransmitted_packets"],
            "missing_verification": [
                "byte accounting",
                "direction",
                "packet length extrema",
                "timeouts",
            ],
        },
        "host_socket": {
            "status": "incompatible",
            "reason": "No completed flow packet/byte statistics",
        },
    }
    matrix["verified_compatible_historical_profiles"] = []
    return matrix
