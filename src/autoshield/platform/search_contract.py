"""Bounded, explicit search contract for the audited NF development adapter."""

from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator


class SearchLimits(BaseModel):
    model_config = ConfigDict(extra="forbid")
    min_recall: float = Field(default=0.5, ge=0, le=1)
    max_fpr: float = Field(default=0.001, gt=0, lt=1)
    max_model_mib: float = Field(default=1.5, gt=0, le=8)
    max_batch_p95_ms_per_row: float = Field(default=5, gt=0, le=100)


class SearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    algorithm: Literal["fixed_reference_bank", "mopso", "random"] = (
        "fixed_reference_bank"
    )
    dataset: Literal["nf_ton_iot_v3_development", "registered_native"] = (
        "nf_ton_iot_v3_development"
    )
    telemetry_profile: Literal[
        "nf_physical14",
        "autoshield_native16_v1",
        "autoshield_window12_v1",
        "future_prefix",
    ] = "nf_physical14"
    native_dataset_id: str | None = Field(default=None, pattern="^[a-f0-9]{64}$")
    candidate_budget: int = Field(default=2, ge=2, le=16)
    fit_rows: int = Field(default=5000, ge=500, le=10000)
    validation_rows: int = Field(default=2000, ge=500, le=5000)
    seed: int = Field(default=42, ge=0, le=2147483640)
    runtime_budget_s: int = Field(default=120, ge=5, le=300)
    memory_budget_mib: int = Field(default=768, ge=256, le=1024)
    classifiers: list[Literal["lightgbm", "extra_trees"]] = Field(
        default_factory=lambda: ["lightgbm", "extra_trees"], min_length=1, max_length=2
    )
    feature_min: int = Field(default=4, ge=1, le=64)
    feature_max: int = Field(default=14, ge=1, le=64)
    constraints: SearchLimits = Field(default_factory=SearchLimits)

    @model_validator(mode="after")
    def valid_space(self):
        if self.telemetry_profile == "autoshield_native16_v1":
            if self.dataset != "registered_native" or self.native_dataset_id is None:
                raise ValueError("Native job requires approved manifest identity")
            if self.constraints != SearchLimits():
                raise ValueError("Native operating targets are frozen")
            if self.algorithm == "fixed_reference_bank" and self.candidate_budget != 2:
                raise ValueError("Native reference bank has two fits")
            self.classifiers = ["extra_trees"]
            self.feature_min, self.feature_max = 8, 16
            return self
        if self.telemetry_profile == "nf_physical14":
            if (
                self.dataset != "nf_ton_iot_v3_development"
                or self.native_dataset_id is not None
                or self.feature_max > 14
            ):
                raise ValueError(
                    "Historical NF adapter only accepts its audited 14-feature dataset"
                )
        elif self.dataset != "registered_native" or self.native_dataset_id is None:
            raise ValueError(
                "Native representations require a separately registered dataset identity; never reuse the NF adapter"
            )
        if self.feature_min > self.feature_max or len(set(self.classifiers)) != len(
            self.classifiers
        ):
            raise ValueError("Invalid feature range or duplicate families")
        if self.algorithm == "fixed_reference_bank" and self.candidate_budget != 2:
            raise ValueError("Reference bank has exactly two configurations")
        if self.algorithm == "fixed_reference_bank":
            if (
                (
                    "classifiers" in self.model_fields_set
                    and self.classifiers != ["lightgbm"]
                )
                or any(
                    k in self.model_fields_set and getattr(self, k) != 14
                    for k in ["feature_min", "feature_max"]
                )
                or self.constraints != SearchLimits()
            ):
                raise ValueError(
                    "Reference bank has fixed LightGBM, all 14 features and original constraints"
                )
            self.classifiers = ["lightgbm"]
            self.feature_min = self.feature_max = 14
        return self


def specification():
    return dict(
        dataset="nf_ton_iot_v3_development",
        telemetry_profile="nf_physical14",
        algorithms=["mopso", "random", "fixed_reference_bank"],
        classifiers=["lightgbm", "extra_trees"],
        feature_search="Train-only mutual information ranking; search top-k with deterministic feature-index tie breaks. Not arbitrary subsets.",
        hyperparameters={
            "n_estimators": [16, 64],
            "max_depth": [3, 8],
            "min_samples_leaf": [1, 10],
            "balanced": [0, 1],
            "feature_count": [1, 14],
        },
        objectives={
            "maximize": ["weighted_f1", "macro_f1"],
            "minimize": [
                "top_label_ece",
                "batch_p95_ms_per_row",
                "serialized_model_mib",
                "fit_seconds",
            ],
        },
        selection_threshold=0.5,
        infeasible_frontier="Normalized recall, FPR, model-size and batch-latency constraint violations plus the six original quality/cost objectives. Historical records without named violation channels keep their original behavior.",
        final_calibration="Locked winner only; separate benign maximum-score calibration",
        partition_boundaries=[0, 13760005, 16060007, 18360007, 27520260],
        max_unique_evaluations=16,
        concurrency=1,
        resource_enforcement="Cooperative time/RSS checks at stage boundaries, not OS-enforced preemption. Fits use one thread and bounded trees/depth/rows.",
        statistical_scope="Development selection only. Search feasibility is not deployment qualification. No protected UNSW data.",
    )
