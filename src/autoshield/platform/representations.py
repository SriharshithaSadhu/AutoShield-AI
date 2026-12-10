"""Typed native dataset declarations; syntax is not verified training evidence."""

from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from autoshield.network.native import contract as native_contract
from autoshield.network.windows import contract as window_contract


def catalog():
    return {
        "autoshield_native16_v1": {
            "contract": native_contract(),
            "adapter_status": "contract_and_feature_derivation_only",
            "training_ready": False,
        },
        "autoshield_window12_v1": {
            "contract": window_contract(),
            "adapter_status": "experimental_window_features_only",
            "training_ready": False,
        },
        "future_prefix": {
            "contract": None,
            "adapter_status": "not_implemented",
            "training_ready": False,
        },
    }


class Partition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    session_id: str = Field(min_length=1, max_length=128)
    start_ns: int = Field(ge=0, le=9223372036854775807)
    end_ns: int = Field(ge=0, le=9223372036854775807)
    unit_ids_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    label_mapping_sha256: str = Field(pattern="^[a-f0-9]{64}$")

    @model_validator(mode="after")
    def ordered(self):
        if self.end_ns <= self.start_ns:
            raise ValueError("Partition must have positive observation duration")
        return self


class NativeDatasetDeclaration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    representation: Literal[
        "autoshield_native16_v1", "autoshield_window12_v1", "future_prefix"
    ]
    schema_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    extractor_identity: str = Field(min_length=1, max_length=100)
    extraction_configuration_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    feature_ids: list[str] = Field(min_length=1, max_length=64)
    label_evidence_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    frozen_protocol_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    fit: Partition
    selection: Partition
    calibration: Partition
    evaluation: Partition

    @model_validator(mode="after")
    def compatible_and_separate(self):
        profile = catalog()[self.representation]["contract"]
        if profile is None:
            raise ValueError(
                "Prefix representation not implemented; cannot declare training compatibility"
            )
        if (
            self.schema_sha256 != profile["schema_sha256"]
            or self.feature_ids != profile["feature_ids"]
        ):
            raise ValueError("Exact native schema and feature order required")
        if self.extractor_identity != profile.get(
            "extractor_version", profile.get("extractor")
        ):
            raise ValueError("Extractor identity mismatch")
        parts = [self.fit, self.selection, self.calibration, self.evaluation]
        for index, left in enumerate(parts):
            for right in parts[index + 1 :]:
                if left.unit_ids_sha256 == right.unit_ids_sha256:
                    raise ValueError("Partitions reuse the same unit identity manifest")
                if (
                    left.source_sha256 == right.source_sha256
                    and left.end_ns > right.start_ns
                ):
                    raise ValueError(
                        "Same-source partitions overlap or violate chronological order"
                    )
        return self


def readiness(declaration):
    return {
        "representation": declaration.representation,
        "declaration_structurally_valid": True,
        "training_ready": False,
        "execution_allowed": False,
        "missing_verification": [
            "Actual source/label evidence has not been imported and independently checked",
            "Unit membership, group separation, embargo and feature availability require record-level verification",
            "Resource qualification and exact source configuration remain unverified",
        ],
        "no_qualified_candidate_is_valid": True,
    }
