"""Resolution-specific retained evidence and agent-declared loss accounting."""

from collections import Counter
from datetime import datetime, timezone
from sqlalchemy import select, func
from .store import NetworkEvent, Sensor, SensorSource, Audit
from autoshield.network.native import transform as native_features
from autoshield.network.windows import transform as window_features


def report(S, mode):
    counts = Counter()
    rejections = Counter()
    native = windows = operational = 0
    with S() as s:
        inference_attempts = s.scalar(
            select(func.coalesce(func.sum(Audit.detail["rows"].as_integer()), 0)).where(
                Audit.kind == "native_offline_inference",
                Audit.detail["mode"].as_string() == mode,
            )
        )
        counts.update(
            dict(
                s.execute(
                    select(NetworkEvent.telemetry_type, func.count())
                    .where(NetworkEvent.mode == mode)
                    .group_by(NetworkEvent.telemetry_type)
                ).all()
            )
        )
        for row in s.scalars(
            select(NetworkEvent)
            .where(
                NetworkEvent.mode == mode,
                NetworkEvent.telemetry_type.in_(
                    ["completed_flow", "active_flow", "window_summary"]
                ),
            )
            .execution_options(yield_per=256)
        ):
            if row.telemetry_type in ("completed_flow", "active_flow"):
                try:
                    native_features(row.data["data"])
                    native += 1
                except ValueError as exc:
                    rejections["native16: " + str(exc)] += 1
            if row.telemetry_type == "window_summary":
                try:
                    window_features(row.data["data"])
                    windows += 1
                except ValueError as exc:
                    rejections["window12: " + str(exc)] += 1
                operational += int(row.data["data"]["flow_evictions"] > 0)
        sensors = []
        for sensor in s.scalars(select(Sensor)):
            spec = s.get(SensorSource, sensor.id)
            if (spec.mode if spec else "live") != mode:
                continue
            h = sensor.health
            f = h.get("flow_counters", {})
            w = h.get("window_counters", {})
            c = h.get("collector_counters", {})
            reasons = []
            for condition, reason in [
                (c.get("queue_dropped", 0) > 0, "collector_packet_queue_loss"),
                (h.get("queue_dropped", 0) > 0, "agent_delivery_queue_loss"),
                (h.get("collection_errors", 0) > 0, "collection_error"),
                (c.get("parse_errors", 0) > 0, "packet_parse_loss"),
                (f.get("capacity_evictions", 0) > 0, "flow_state_pressure"),
                (w.get("late_packets", 0) > 0, "late_window_packets"),
                (w.get("capacity_partial_windows", 0) > 0, "window_state_pressure"),
            ]:
                if condition:
                    reasons.append(reason)
            age = (
                (
                    datetime.now(timezone.utc)
                    - datetime.fromisoformat(sensor.last_heartbeat)
                ).total_seconds()
                if sensor.last_heartbeat
                else None
            )
            if age is None or age > 15:
                reasons.append("no_recent_heartbeat")
            sensors.append(
                {
                    "sensor_id": sensor.id,
                    "name": sensor.name,
                    "provider": sensor.adapter,
                    "interface": sensor.interface,
                    "mode": mode,
                    "state": "degraded" if reasons else "observing_unqualified",
                    "degradation_reasons": reasons,
                    "agent_declared_flow": f,
                    "agent_declared_window": w,
                    "collector": c,
                    "outbound_queue_high_water": h.get("outbound_queue_high_water"),
                    "packet_processing_ns_total": h.get("packet_processing_ns_total"),
                    "packet_processing_ns_max": h.get("packet_processing_ns_max"),
                    "queue_dropped": h.get("queue_dropped"),
                    "packet_queue_dropped": h.get("packet_queue_dropped"),
                    "summary_queue_dropped": h.get("summary_queue_dropped"),
                    "window_queue_dropped": h.get("window_queue_dropped"),
                    "delivery_policy": h.get("delivery_policy"),
                    "delivery_errors": h.get("delivery_errors"),
                    "kernel_capture_drops": h.get("kernel_packet_drops"),
                    "flow_state_capacity": h.get("flow_state_capacity"),
                    "peak_flow_occupancy": h.get("peak_flow_occupancy"),
                    "heartbeat_age_s": age,
                    "collecting": h.get("collecting"),
                }
            )
    return {
        "mode": mode,
        "retained_observations_by_resolution": dict(counts),
        "feature_computability": {
            "native16": {
                "numerator": native,
                "denominator": counts["completed_flow"] + counts["active_flow"],
                "unit": "retained exported flow segments",
            },
            "window12": {
                "numerator": windows,
                "denominator": counts["window_summary"],
                "unit": "retained window summaries",
            },
        },
        "exclusion_reasons": dict(rejections),
        "windows_reporting_flow_evictions": operational,
        "actual_ml_inference_attempts": inference_attempts,
        "inference_count_scope": "Audited native offline API attempts may repeat and need not link to retained telemetry; not a security coverage ratio. Automatic qualified live inference remains unavailable.",
        "qualified_live_models": 0,
        "model_unavailability_reason": "No qualified model for packet, native completed-flow or window representation",
        "sensors": sensors,
        "network_safe_verdict": None,
        "scope": "Retained evidence and latest agent-declared counters; different units never pooled. Computable features are not security coverage, training readiness or inference. Kernel/transport losses may be unknown; stale counters are not current capture rates.",
    }
