"""Typed evidence and profile-scoped qualification; no statistical claims by default."""

from enum import Enum
import hashlib, json, platform, sys
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator


class State(str, Enum):
    UNQUALIFIED = "unqualified"
    INSUFFICIENT = "insufficient_evidence"
    PENDING = "evaluation_pending"
    QUALIFIED = "qualified_for_profile"
    DEPLOYED = "deployed"
    RETIRED = "retired"


class Schema(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    fields: list[str]
    units: dict[str, str]
    representation: str
    dimension: int = Field(gt=0)
    availability: str = "completed_flow_summary"

    def fingerprint(self):
        return hashlib.sha256(
            json.dumps(
                self.model_dump(), sort_keys=True, separators=(",", ":")
            ).encode()
        ).hexdigest()

    @model_validator(mode="after")
    def unique_fields(self):
        if not self.fields or len(set(self.fields)) != len(self.fields):
            raise ValueError("Schema fields must be unique and nonempty")
        return self


class Evaluation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dataset: str
    partition: str
    benign: int = Field(ge=0)
    attacks: int = Field(ge=0)
    fp: int = Field(ge=0)
    tp: int = Field(ge=0)
    source_sha256: str | None = None
    independent: bool = False

    @model_validator(mode="after")
    def counts(self):
        if self.fp > self.benign or self.tp > self.attacks:
            raise ValueError("Inconsistent confusion counts")
        return self

    @property
    def fpr(self):
        return self.fp / self.benign if self.benign else None

    @property
    def recall(self):
        return self.tp / self.attacks if self.attacks else None


class Resource(BaseModel):
    model_config = ConfigDict(extra="forbid")
    metric: Literal[
        "model_bytes", "single_flow_service_p95_ms", "process_peak_rss_bytes"
    ]
    value: float = Field(ge=0, allow_inf_nan=False)
    environment: str
    definition: str
    source: str


class CandidateEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version_id: str
    model_id: str
    artifact_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    artifact_integrity: Literal["verified", "invalid", "unchecked"] = "unchecked"
    feature_schema: Schema
    schema_verified: bool = False
    training: dict
    selection: dict
    calibration: dict
    evaluation: Evaluation | None = None
    per_family: dict = Field(default_factory=dict)
    worst_window: dict = Field(default_factory=dict)
    uncertainty: dict = Field(default_factory=lambda: {"status": "not_established"})
    resources: list[Resource] = Field(default_factory=list)
    application_validation: dict = Field(default_factory=dict)
    deployment_environment: str | None = None
    collector_arrival_verified: bool = False
    source_reports: list[str] = Field(default_factory=list)
    status_note: str = "Research evidence; qualification is profile-scoped."

    @model_validator(mode="after")
    def calibration_value(self):
        value = self.calibration.get("threshold")
        if value is not None:
            import math

            if not isinstance(value, (int, float)) or not math.isfinite(value):
                raise ValueError("Calibration threshold must be finite")
        return self


class Profile(BaseModel):
    id: str
    mode: Literal["historical_replay", "live"]
    min_recall: float = Field(default=0.5, ge=0, le=1)
    max_fpr: float = Field(default=0.001, gt=0, lt=1)
    max_single_flow_p95_ms: float = Field(default=5, gt=0)
    max_model_bytes: int = Field(default=1572864, gt=0)
    max_process_peak_rss_bytes: int = Field(default=536870912, gt=0)
    max_worst_window_fpr: float | None = None


PROFILES = {
    p.id: p
    for p in [
        Profile(id="desktop_historical_replay", mode="historical_replay"),
        Profile(id="desktop_live", mode="live"),
    ]
}


def environment_id():
    raw = {
        "os": sys.platform,
        "architecture": platform.machine(),
        "processor": platform.processor(),
    }
    return hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()


def qualify(e: CandidateEvidence, p: Profile, target_environment: str):
    failed = []
    missing = []
    observed = None
    if e.artifact_integrity == "invalid":
        failed.append("Artifact checksum mismatch.")
    elif e.artifact_integrity != "verified":
        missing.append("Artifact integrity not verified.")
    if not e.schema_verified:
        missing.append("Runtime feature schema not verified.")
    if not e.training or not e.calibration:
        missing.append("Training/calibration provenance is incomplete.")
    if e.calibration.get("threshold") is None:
        missing.append("Calibrated operating threshold unavailable.")
    v = e.evaluation
    if v:
        observed = (
            v.fpr is not None
            and v.recall is not None
            and v.fpr <= p.max_fpr
            and v.recall >= p.min_recall
        )
        if v.fpr is None:
            missing.append("No benign evaluation support.")
        elif v.fpr > p.max_fpr:
            failed.append("Observed pooled FPR exceeds the profile cap.")
        if v.recall is None:
            missing.append("No attack evaluation support.")
        elif v.recall < p.min_recall:
            failed.append("Observed attack recall is below the profile floor.")
    else:
        missing.append("Evaluation is pending.")
    if p.max_worst_window_fpr is not None:
        worst = e.worst_window.get("fpr")
        if worst is None:
            missing.append("Worst-window evidence unavailable.")
        elif worst > p.max_worst_window_fpr:
            failed.append("Observed worst-window FPR exceeds the profile cap.")
    required = {
        "model_bytes": p.max_model_bytes,
        "single_flow_service_p95_ms": p.max_single_flow_p95_ms,
        "process_peak_rss_bytes": p.max_process_peak_rss_bytes,
    }
    for metric, limit in required.items():
        measurements = [
            r
            for r in e.resources
            if r.metric == metric and r.environment == target_environment
        ]
        if not measurements:
            missing.append(
                "Missing target-environment resource evidence: " + metric + "."
            )
        elif max(r.value for r in measurements) > limit:
            failed.append("Measured resource exceeds profile limit: " + metric + ".")
    if e.deployment_environment != target_environment:
        missing.append("Deployment environment differs from measured evidence.")
    validation = e.application_validation
    if (
        not validation.get("decisions_match")
        or validation.get("maximum_score_error") != 0
        or (v and validation.get("rows") != v.benign + v.attacks)
    ):
        missing.append(
            "Complete application prediction-equivalence evidence unavailable."
        )
    if validation.get("model_sha256") != e.artifact_sha256:
        missing.append("Application validation is not linked to this artifact hash.")
    if (
        validation.get("threshold") != e.calibration.get("threshold")
        or validation.get("schema_sha256") != e.feature_schema.fingerprint()
    ):
        missing.append(
            "Application validation is not linked to this threshold and feature schema."
        )
    if p.mode == "live":
        if not v or not v.independent:
            missing.append(
                "Independent-network evaluation is required for live qualification."
            )
        if not e.collector_arrival_verified:
            missing.append("Live collector-arrival semantics are unverified.")
        if e.uncertainty.get("status") != "assumptions_verified":
            missing.append(
                "Statistical operating-point assumptions are not established."
            )
        else:
            upper = e.uncertainty.get("fpr_upper_bound")
            lower = e.uncertainty.get("recall_lower_bound")
            if not isinstance(upper, (int, float)) or not 0 <= upper <= p.max_fpr:
                missing.append("A valid FPR upper bound under the cap is required.")
            if not isinstance(lower, (int, float)) or not p.min_recall <= lower <= 1:
                missing.append(
                    "A valid recall lower bound above the floor is required."
                )
            if e.uncertainty.get("model_sha256") != e.artifact_sha256:
                missing.append("Statistical evidence is not linked to this artifact.")
    state = (
        State.UNQUALIFIED
        if failed
        else (
            State.PENDING
            if v is None
            else State.INSUFFICIENT if missing else State.QUALIFIED
        )
    )
    return dict(
        state=state.value,
        profile=p.id,
        mode=p.mode,
        eligible=state == State.QUALIFIED,
        observed_constraint_compliance=observed,
        failures=failed,
        missing_evidence=missing,
        reasons=failed + missing,
        guarantee=(
            "No population or future-traffic guarantee. Historical qualification authorizes only the named measured replay profile."
            if p.mode == "historical_replay"
            else "Qualification remains conditional on documented evidence and assumptions."
        ),
    )
