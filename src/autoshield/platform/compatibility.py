"""Structural compatibility never establishes exporter equivalence or qualification."""

from .evidence import Schema


def assess_sensor_model(contract: dict, required: Schema):
    missing = sorted(set(required.fields) - set(contract.get("fields", [])))
    result = {
        "required_schema_sha256": required.fingerprint(),
        "missing_fields": missing,
        "verified_feature_equivalence": False,
        "inference_permitted": False,
    }
    if missing:
        return {
            **result,
            "status": "unsupported_features",
            "reason": "Required model input observations are unavailable; zero filling, imputation or unit guessing is forbidden at this sensor boundary.",
        }
    if contract.get("observation_unit") != "completed_flow_summary":
        return {
            **result,
            "status": "incompatible_exporter_semantics",
            "reason": "Completed-flow model cannot consume socket snapshots or packet-level events.",
        }
    if (
        contract.get("units") != required.units
        or contract.get("feature_definition_profile") != required.name
    ):
        return {
            **result,
            "status": "unverified_feature_equivalence",
            "reason": "Names alone do not verify units, direction, byte accounting, termination or timeout rules.",
        }
    return {
        **result,
        "status": "compatible_schema",
        "reason": "Structural schema matches, but independent extraction equivalence and live model qualification are still required.",
    }
