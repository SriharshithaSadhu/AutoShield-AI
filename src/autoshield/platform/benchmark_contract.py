"""Configuration identity for measured system benchmarks; no new optimizer."""

from typing import Literal
from pydantic import BaseModel, ConfigDict, Field
from autoshield.network.windows import contract


class BenchmarkConfiguration(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["autoshield_system_benchmark_v1"] = (
        "autoshield_system_benchmark_v1"
    )
    hardware_evidence_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    workload_evidence_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    flow_state_capacity: int = Field(ge=1, le=16384)
    window_profile: Literal["autoshield_window12_v1"] = "autoshield_window12_v1"
    window_schema_sha256: Literal[contract()["schema_sha256"]] = contract()[
        "schema_sha256"
    ]
    collector_queue_capacity: Literal[256] = 256
    outbound_queue_slots: Literal[320] = 320
    pending_slots: Literal[32] = 32
    delivery_policy: Literal["fifo", "resolution_priority"]
    units: Literal[
        "Separate packet/flow/window accounting; latency reference required"
    ] = "Separate packet/flow/window accounting; latency reference required"
    qualification: Literal["Engineering measurement, not detection accuracy"] = (
        "Engineering measurement, not detection accuracy"
    )
